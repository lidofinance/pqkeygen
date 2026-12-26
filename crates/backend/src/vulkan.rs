//! The Vulkan backend: shaders/xmss.comp (a port of the CUDA kernels) on any Vulkan 1.2
//! device with shaderInt64: NVIDIA, AMD (RADV), Intel (ANV), Mesa dozen on WSL, llvmpipe for correctness. leanXMSS
//! and leanVRF.
//!
//! One compute queue, six pipelines (secrets, chains, leaves, nodes; vrf_units, vrf_nodes) and the buffers of one
//! batch. Every call uploads its key's templates; `wipe` and drop zero every device and host-visible buffer. The
//! VRF reuses the leanXMSS buffers: its units go to L, the heights above them to A and B, and the result comes
//! back through the staging buffer.
//!
//! build.rs compiles the shaders in six Keccak variants (lane form plain, halves or interleaved; rounds unrolled or
//! a loop) and all are embedded; [`KernelOptions`] picks one at open time, from `PQKEYGEN_VULKAN_ROTATE` and
//! `PQKEYGEN_VULKAN_ROUNDS`. The device line names it.

use std::ffi::CStr;
use std::io::Cursor;
use std::ops::Range;

use ash::vk;

use crate::{
    BackendInfo, DeviceKind, Error, Result, SubtreeBackend, VrfJob, VrfValue, XMSS_CACHED_LEVEL, XmssDigest, XmssJob,
};

const RATE_LANES: usize = 17;
const LEAF_BYTES: u64 = 1600;
const V: u32 = 80;
const WG: u32 = 128;
/// The vrf_units shader's work group: 17 shared lanes a thread stay under Vulkan's guaranteed 16 KiB.
const VRF_WG: u32 = 64;
const VRF_BATCH_LOG: u32 = 10;
/// Templates in TMPL: the four leanXMSS ones, then the leanVRF secret and surrogate inputs.
const TEMPLATES: usize = 6;
/// Leaves per batch at most: 2^18, 256 level-10 nodes. Smaller when the device limits storage buffers.
pub const MAX_BATCH: u32 = 1 << 18;

/// The six kernels of one Keccak variant, as build.rs names them.
macro_rules! spv {
    ($v:literal) => {
        [
            include_bytes!(concat!(env!("OUT_DIR"), "/secrets_", $v, ".spv")).as_slice(),
            include_bytes!(concat!(env!("OUT_DIR"), "/chains_", $v, ".spv")).as_slice(),
            include_bytes!(concat!(env!("OUT_DIR"), "/leaves_", $v, ".spv")).as_slice(),
            include_bytes!(concat!(env!("OUT_DIR"), "/nodes_", $v, ".spv")).as_slice(),
            include_bytes!(concat!(env!("OUT_DIR"), "/vrf_units_", $v, ".spv")).as_slice(),
            include_bytes!(concat!(env!("OUT_DIR"), "/vrf_nodes_", $v, ".spv")).as_slice(),
        ]
    };
}
/// Indexed by `KernelOptions::index`.
const SPV: [[&[u8]; 6]; 6] = [
    spv!("plain_unroll"),
    spv!("plain_loop"),
    spv!("halves_unroll"),
    spv!("halves_loop"),
    spv!("interleaved_unroll"),
    spv!("interleaved_loop"),
];

/// The Keccak lane form of the shaders (`PQ_ROT` in shaders/xmss.comp).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rotate {
    /// 64-bit lanes, rotates as 64-bit shifts.
    Plain,
    /// 64-bit lanes, each rotate as shifts on the two 32-bit halves.
    Halves,
    /// Each lane as its even and odd bits in two 32-bit words, so a rotate is two 32-bit rotates.
    Interleaved,
}

impl Rotate {
    pub const ALL: [Rotate; 3] = [Rotate::Plain, Rotate::Halves, Rotate::Interleaved];

    pub fn name(self) -> &'static str {
        match self {
            Rotate::Plain => "plain",
            Rotate::Halves => "halves",
            Rotate::Interleaved => "interleaved",
        }
    }
}

/// Which compiled shader variant the backend loads: the lane form, and whether the 24 Keccak rounds (and the 13
/// blocks of the leaf hash) are unrolled or kept as loops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelOptions {
    pub rotate: Rotate,
    pub rounds_loop: bool,
}

impl KernelOptions {
    /// Interleaved lanes, rounds as a loop: on dozen over the RTX 5060 Ti 18% faster at 2^24 leaves and 21% on the
    /// full VRF than plain unrolled, the earlier default, and its pipelines compile in 1 s instead of 16 s
    /// (docs/backends.md, "Vulkan variants"). On NVIDIA's own Windows driver it is second by 2.5%; `PQKEYGEN_VULKAN_*` picks another variant.
    pub const DEFAULT: KernelOptions = KernelOptions { rotate: Rotate::Interleaved, rounds_loop: true };

    /// Every variant, the default first.
    pub fn all() -> Vec<KernelOptions> {
        let mut v = vec![Self::DEFAULT];
        for rotate in Rotate::ALL {
            for rounds_loop in [false, true] {
                let o = KernelOptions { rotate, rounds_loop };
                if o != Self::DEFAULT {
                    v.push(o);
                }
            }
        }
        v
    }

    /// The values of `PQKEYGEN_VULKAN_ROTATE` (plain, halves, interleaved) and `PQKEYGEN_VULKAN_ROUNDS` (unroll,
    /// loop); `None` (unset) takes the default.
    pub fn parse(rotate: Option<&str>, rounds: Option<&str>) -> Result<Self> {
        let rotate = match rotate {
            None => Self::DEFAULT.rotate,
            Some(s) => Rotate::ALL
                .into_iter()
                .find(|r| r.name() == s)
                .ok_or_else(|| Error::Device(format!("PQKEYGEN_VULKAN_ROTATE={s}: plain, halves or interleaved")))?,
        };
        let rounds_loop = match rounds {
            None => Self::DEFAULT.rounds_loop,
            Some("unroll") => false,
            Some("loop") => true,
            Some(s) => return Err(Error::Device(format!("PQKEYGEN_VULKAN_ROUNDS={s}: unroll or loop"))),
        };
        Ok(Self { rotate, rounds_loop })
    }

    /// From the environment; unset variables take the defaults.
    pub fn from_env() -> Result<Self> {
        let rotate = std::env::var("PQKEYGEN_VULKAN_ROTATE").ok();
        let rounds = std::env::var("PQKEYGEN_VULKAN_ROUNDS").ok();
        Self::parse(rotate.as_deref(), rounds.as_deref())
    }

    fn index(self) -> usize {
        let r = match self.rotate {
            Rotate::Plain => 0,
            Rotate::Halves => 1,
            Rotate::Interleaved => 2,
        };
        2 * r + usize::from(self.rounds_loop)
    }

    /// As the device line shows it: `rotate interleaved | rounds loop`.
    pub fn describe(self) -> String {
        format!("rotate {} | rounds {}", self.rotate.name(), if self.rounds_loop { "loop" } else { "unroll" })
    }
}

/// A lane in the interleaved form the shaders read templates in: odd bits << 32 | even bits.
fn interleave(v: u64) -> u64 {
    let (mut even, mut odd) = (0u64, 0u64);
    for i in 0..32 {
        even |= ((v >> (2 * i)) & 1) << i;
        odd |= ((v >> (2 * i + 1)) & 1) << i;
    }
    (odd << 32) | even
}

const K_SECRETS: usize = 0;
const K_CHAINS: usize = 1;
const K_LEAVES: usize = 2;
const K_NODES: usize = 3;
const K_VRF_UNITS: usize = 4;
const K_VRF_NODES: usize = 5;

fn vk_err(what: &str) -> impl Fn(vk::Result) -> Error + '_ {
    move |e| Error::Device(format!("vulkan {what}: {e}"))
}

struct Described {
    name: String,
    driver: String,
    kind: vk::PhysicalDeviceType,
    int64: bool,
    max_storage_range: u32,
    max_alloc: u64,
}

impl Described {
    fn line(&self) -> String {
        format!(
            "{} | {} | {:?} | shaderInt64 {} | max storage buffer {} MiB",
            self.name,
            self.driver,
            self.kind,
            self.int64,
            self.max_storage_range >> 20
        )
    }
}

fn instance(entry: &ash::Entry) -> Result<ash::Instance> {
    let app = vk::ApplicationInfo::default().application_name(c"pqkeygen").api_version(vk::API_VERSION_1_2);
    unsafe { entry.create_instance(&vk::InstanceCreateInfo::default().application_info(&app), None) }
        .map_err(vk_err("create instance"))
}

fn describe(instance: &ash::Instance, pd: vk::PhysicalDevice) -> Described {
    let mut drv = vk::PhysicalDeviceDriverProperties::default();
    let mut m3 = vk::PhysicalDeviceMaintenance3Properties::default();
    let mut p2 = vk::PhysicalDeviceProperties2::default().push_next(&mut drv).push_next(&mut m3);
    unsafe { instance.get_physical_device_properties2(pd, &mut p2) };
    let p = p2.properties;
    let feats = unsafe { instance.get_physical_device_features(pd) };
    let cstr = |b: &[std::ffi::c_char]| unsafe { CStr::from_ptr(b.as_ptr()) }.to_string_lossy().into_owned();
    Described {
        name: cstr(&p.device_name),
        driver: format!("{} {}", cstr(&drv.driver_name), cstr(&drv.driver_info)),
        kind: p.device_type,
        int64: feats.shader_int64 == vk::TRUE,
        max_storage_range: p.limits.max_storage_buffer_range,
        max_alloc: m3.max_memory_allocation_size,
    }
}

fn load() -> Result<(ash::Entry, ash::Instance, Vec<vk::PhysicalDevice>)> {
    let entry = unsafe { ash::Entry::load() }.map_err(|e| Error::Device(format!("load the Vulkan loader: {e}")))?;
    let instance = instance(&entry)?;
    let pds = match unsafe { instance.enumerate_physical_devices() } {
        Ok(p) => p,
        Err(e) => {
            unsafe { instance.destroy_instance(None) };
            return Err(vk_err("enumerate devices")(e));
        }
    };
    Ok((entry, instance, pds))
}

/// Every Vulkan device the loader sees.
pub fn devices() -> Result<Vec<String>> {
    let (_entry, instance, pds) = load()?;
    let out = pds.iter().map(|&pd| describe(&instance, pd).line()).collect();
    unsafe { instance.destroy_instance(None) };
    Ok(out)
}

/// The leaf kernels' templates: P, the address type, the padding, and in T_PRF the seed (as the CUDA host code).
fn templates(seed: &[u8; 32], pp: &[u8; 20]) -> [[u64; RATE_LANES]; 4] {
    fn put(l: &mut [u64; RATE_LANES], pos: usize, bytes: &[u8]) {
        for (t, &b) in bytes.iter().enumerate() {
            l[(pos + t) >> 3] ^= (b as u64) << (8 * ((pos + t) & 7));
        }
    }
    fn prefix(l: &mut [u64; RATE_LANES], pp: &[u8; 20], typ: u8) {
        put(l, 0, pp);
        put(l, 29, &[typ]);
    }
    fn pad(l: &mut [u64; RATE_LANES], len: usize, first: u8) {
        put(l, len, &[first]);
        put(l, 135, &[0x80]);
    }
    let mut t = [[0u64; RATE_LANES]; 4];
    prefix(&mut t[0], pp, 5);
    put(&mut t[0], 42, seed);
    pad(&mut t[0], 74, 0x1F);
    prefix(&mut t[1], pp, 0);
    pad(&mut t[1], 62, 0x01);
    prefix(&mut t[2], pp, 1); // lanes 0..4 only; the leaf kernel adds the rest of the 13 blocks
    prefix(&mut t[3], pp, 2);
    pad(&mut t[3], 82, 0x01);
    t
}

/// The leanVRF templates: "VRF_SECRET" | seed (batch index at bytes 42..49) and "VRF_SURROGATE" | seed (index at
/// 45..52, height at 53), each padded for SHAKE256.
fn vrf_templates(seed: &[u8; 32]) -> [[u64; RATE_LANES]; 2] {
    fn put(l: &mut [u64; RATE_LANES], pos: usize, bytes: &[u8]) {
        for (t, &b) in bytes.iter().enumerate() {
            l[(pos + t) >> 3] ^= (b as u64) << (8 * ((pos + t) & 7));
        }
    }
    let mut t = [[0u64; RATE_LANES]; 2];
    put(&mut t[0], 0, b"VRF_SECRET");
    put(&mut t[0], 10, seed);
    put(&mut t[0], 50, &[0x1F]);
    put(&mut t[1], 0, b"VRF_SURROGATE");
    put(&mut t[1], 13, seed);
    put(&mut t[1], 54, &[0x1F]);
    for l in &mut t {
        put(l, 135, &[0x80]);
    }
    t
}

fn wipe_mem(p: *mut u8, n: usize) {
    for i in 0..n {
        unsafe { std::ptr::write_volatile(p.add(i), 0) };
    }
}

struct Buf {
    buf: vk::Buffer,
    mem: vk::DeviceMemory,
    size: u64,
    map: *mut u8, // null unless host-visible
}

pub struct Vulkan {
    _entry: ash::Entry,
    instance: ash::Instance,
    device: ash::Device,
    queue: vk::Queue,
    cpool: vk::CommandPool,
    cmd: vk::CommandBuffer,
    fence: vk::Fence,
    dsl: vk::DescriptorSetLayout,
    playout: vk::PipelineLayout,
    pipes: [vk::Pipeline; 6],
    dpool: vk::DescriptorPool,
    /// [leaf kernels: below A, out L], [level 1: L to A], [A to B], [B to A].
    sets: [vk::DescriptorSet; 4],
    bufs: Vec<Buf>,
    batch: u32,
    name: String,
    device_kind: DeviceKind,
    opts: KernelOptions,
}

// Used only through &mut self; Vulkan handles may move between threads.
unsafe impl Send for Vulkan {}

const TMPL: usize = 0;
const E: usize = 1;
const L: usize = 2;
const A: usize = 3;
const B: usize = 4;
const READBACK: usize = 5;
const STAGING: usize = 6;

impl Vulkan {
    /// Opens device `index`, or the first discrete GPU, or device 0, with the shader variant that
    /// `PQKEYGEN_VULKAN_ROTATE` and `PQKEYGEN_VULKAN_ROUNDS` select (default: `KernelOptions::DEFAULT`).
    pub fn open(index: Option<usize>) -> Result<Self> {
        Self::open_with(index, KernelOptions::from_env()?)
    }

    /// `open` with shader variant `opts`, whatever the environment says.
    pub fn open_with(index: Option<usize>, opts: KernelOptions) -> Result<Self> {
        let (entry, instance, pds) = load()?;
        let r = Self::open_in(entry, instance.clone(), &pds, index, opts);
        if r.is_err() {
            unsafe { instance.destroy_instance(None) };
        }
        r
    }

    fn open_in(
        entry: ash::Entry,
        instance: ash::Instance,
        pds: &[vk::PhysicalDevice],
        index: Option<usize>,
        opts: KernelOptions,
    ) -> Result<Self> {
        let i = match index {
            Some(i) if i < pds.len() => i,
            Some(i) => return Err(Error::Device(format!("vulkan device {i}: only {} devices", pds.len()))),
            None => pds
                .iter()
                .position(|&pd| describe(&instance, pd).kind == vk::PhysicalDeviceType::DISCRETE_GPU)
                .unwrap_or(0),
        };
        let pd = *pds.get(i).ok_or_else(|| Error::Device("no Vulkan device".into()))?;
        let d = describe(&instance, pd);
        if !d.int64 {
            return Err(Error::Device(format!("{}: no shaderInt64", d.name)));
        }
        let limit = u64::from(d.max_storage_range).min(d.max_alloc);
        let mut batch = MAX_BATCH;
        while batch > 1024 && u64::from(batch) * LEAF_BYTES > limit {
            batch /= 2;
        }
        if u64::from(batch) * LEAF_BYTES > limit {
            return Err(Error::Device(format!("{}: storage buffers too small", d.name)));
        }
        let qfs = unsafe { instance.get_physical_device_queue_family_properties(pd) };
        let qfi = qfs
            .iter()
            .position(|q| q.queue_flags.contains(vk::QueueFlags::COMPUTE))
            .ok_or_else(|| Error::Device("no compute queue".into()))? as u32;
        let feats = vk::PhysicalDeviceFeatures::default().shader_int64(true);
        let prio = [1.0f32];
        let qci = [vk::DeviceQueueCreateInfo::default().queue_family_index(qfi).queue_priorities(&prio)];
        let device = unsafe {
            instance.create_device(
                pd,
                &vk::DeviceCreateInfo::default().queue_create_infos(&qci).enabled_features(&feats),
                None,
            )
        }
        .map_err(vk_err("create device"))?;
        let queue = unsafe { device.get_device_queue(qfi, 0) };
        let memprops = unsafe { instance.get_physical_device_memory_properties(pd) };

        let new_buf = |size: u64, usage: vk::BufferUsageFlags, host: bool| -> Result<Buf> {
            let buf = unsafe {
                device.create_buffer(
                    &vk::BufferCreateInfo::default().size(size).usage(usage).sharing_mode(vk::SharingMode::EXCLUSIVE),
                    None,
                )
            }
            .map_err(vk_err("create buffer"))?;
            let req = unsafe { device.get_buffer_memory_requirements(buf) };
            let want = if host {
                vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_COHERENT
            } else {
                vk::MemoryPropertyFlags::DEVICE_LOCAL
            };
            let types = &memprops.memory_types[..memprops.memory_type_count as usize];
            let ok = |i: usize, f: vk::MemoryPropertyFlags| {
                req.memory_type_bits & (1 << i) != 0 && types[i].property_flags.contains(f)
            };
            // Readback prefers cached host memory; device buffers prefer memory the host cannot map.
            let idx = (0..types.len())
                .find(|&i| {
                    ok(i, want)
                        && if host {
                            types[i].property_flags.contains(vk::MemoryPropertyFlags::HOST_CACHED)
                        } else {
                            !types[i].property_flags.contains(vk::MemoryPropertyFlags::HOST_VISIBLE)
                        }
                })
                .or_else(|| (0..types.len()).find(|&i| ok(i, want)))
                .ok_or_else(|| Error::Device("no suitable memory type".into()))?;
            let mem = unsafe {
                device.allocate_memory(
                    &vk::MemoryAllocateInfo::default().allocation_size(req.size).memory_type_index(idx as u32),
                    None,
                )
            }
            .map_err(vk_err("allocate memory"))?;
            unsafe { device.bind_buffer_memory(buf, mem, 0) }.map_err(vk_err("bind memory"))?;
            let map = if host {
                unsafe { device.map_memory(mem, 0, vk::WHOLE_SIZE, vk::MemoryMapFlags::empty()) }
                    .map_err(vk_err("map memory"))? as *mut u8
            } else {
                std::ptr::null_mut()
            };
            Ok(Buf { buf, mem, size, map })
        };
        let dev_usage = vk::BufferUsageFlags::STORAGE_BUFFER
            | vk::BufferUsageFlags::TRANSFER_SRC
            | vk::BufferUsageFlags::TRANSFER_DST;
        let host_usage = vk::BufferUsageFlags::TRANSFER_SRC | vk::BufferUsageFlags::TRANSFER_DST;
        let e_size = u64::from(batch) * LEAF_BYTES;
        let bufs = vec![
            new_buf((TEMPLATES * RATE_LANES * 8) as u64, dev_usage, false)?,
            new_buf(e_size, dev_usage, false)?,
            new_buf(u64::from(batch) * 20, dev_usage, false)?,
            new_buf(u64::from(batch) / 2 * 20, dev_usage, false)?,
            new_buf(u64::from(batch) / 2 * 20, dev_usage, false)?,
            new_buf(u64::from(batch >> XMSS_CACHED_LEVEL) * 20, host_usage, true)?,
            new_buf(e_size.min(64 << 20), host_usage, true)?,
        ];

        let bindings: Vec<_> = (0..5)
            .map(|i| {
                vk::DescriptorSetLayoutBinding::default()
                    .binding(i)
                    .descriptor_type(vk::DescriptorType::STORAGE_BUFFER)
                    .descriptor_count(1)
                    .stage_flags(vk::ShaderStageFlags::COMPUTE)
            })
            .collect();
        let dsl = unsafe {
            device.create_descriptor_set_layout(&vk::DescriptorSetLayoutCreateInfo::default().bindings(&bindings), None)
        }
        .map_err(vk_err("descriptor set layout"))?;
        // 12 bytes for the leanXMSS kernels, 32 for the leanVRF ones.
        let pcr = [vk::PushConstantRange::default().stage_flags(vk::ShaderStageFlags::COMPUTE).offset(0).size(32)];
        let playout = unsafe {
            device.create_pipeline_layout(
                &vk::PipelineLayoutCreateInfo::default()
                    .set_layouts(std::slice::from_ref(&dsl))
                    .push_constant_ranges(&pcr),
                None,
            )
        }
        .map_err(vk_err("pipeline layout"))?;
        let mut pipes = [vk::Pipeline::null(); 6];
        for (k, spv) in SPV[opts.index()].iter().enumerate() {
            let code = ash::util::read_spv(&mut Cursor::new(spv)).map_err(|e| Error::Device(format!("SPIR-V: {e}")))?;
            let module =
                unsafe { device.create_shader_module(&vk::ShaderModuleCreateInfo::default().code(&code), None) }
                    .map_err(vk_err("shader module"))?;
            let ci = vk::ComputePipelineCreateInfo::default()
                .stage(
                    vk::PipelineShaderStageCreateInfo::default()
                        .stage(vk::ShaderStageFlags::COMPUTE)
                        .module(module)
                        .name(c"main"),
                )
                .layout(playout);
            let p = unsafe { device.create_compute_pipelines(vk::PipelineCache::null(), &[ci], None) };
            unsafe { device.destroy_shader_module(module, None) };
            pipes[k] = p.map_err(|(_, e)| vk_err("compute pipeline")(e))?[0];
        }
        let sizes = [vk::DescriptorPoolSize { ty: vk::DescriptorType::STORAGE_BUFFER, descriptor_count: 20 }];
        let dpool = unsafe {
            device.create_descriptor_pool(&vk::DescriptorPoolCreateInfo::default().max_sets(4).pool_sizes(&sizes), None)
        }
        .map_err(vk_err("descriptor pool"))?;
        let layouts = [dsl; 4];
        let sets: [vk::DescriptorSet; 4] = unsafe {
            device.allocate_descriptor_sets(
                &vk::DescriptorSetAllocateInfo::default().descriptor_pool(dpool).set_layouts(&layouts),
            )
        }
        .map_err(vk_err("descriptor sets"))?
        .try_into()
        .expect("four sets");
        // Binding 0 templates, 1 and 2 E (as 64- and 32-bit words), 3 the level below, 4 the output.
        for (set, below, out) in [(sets[0], A, L), (sets[1], L, A), (sets[2], A, B), (sets[3], B, A)] {
            let infos: Vec<_> = [TMPL, E, E, below, out]
                .iter()
                .map(|&x| vk::DescriptorBufferInfo { buffer: bufs[x].buf, offset: 0, range: vk::WHOLE_SIZE })
                .collect();
            let writes: Vec<_> = infos
                .iter()
                .enumerate()
                .map(|(i, info)| {
                    vk::WriteDescriptorSet::default()
                        .dst_set(set)
                        .dst_binding(i as u32)
                        .descriptor_type(vk::DescriptorType::STORAGE_BUFFER)
                        .buffer_info(std::slice::from_ref(info))
                })
                .collect();
            unsafe { device.update_descriptor_sets(&writes, &[]) };
        }
        let cpool = unsafe {
            device.create_command_pool(
                &vk::CommandPoolCreateInfo::default()
                    .queue_family_index(qfi)
                    .flags(vk::CommandPoolCreateFlags::RESET_COMMAND_BUFFER),
                None,
            )
        }
        .map_err(vk_err("command pool"))?;
        let cmd = unsafe {
            device.allocate_command_buffers(
                &vk::CommandBufferAllocateInfo::default()
                    .command_pool(cpool)
                    .level(vk::CommandBufferLevel::PRIMARY)
                    .command_buffer_count(1),
            )
        }
        .map_err(vk_err("command buffer"))?[0];
        let fence = unsafe { device.create_fence(&vk::FenceCreateInfo::default(), None) }.map_err(vk_err("fence"))?;
        let name = format!("vulkan:{i} {} | {} (batch {batch} leaves)", d.line(), opts.describe());
        Ok(Vulkan {
            _entry: entry,
            instance,
            device,
            queue,
            cpool,
            cmd,
            fence,
            dsl,
            playout,
            pipes,
            dpool,
            sets,
            bufs,
            batch,
            name,
            device_kind: match d.kind {
                vk::PhysicalDeviceType::CPU => DeviceKind::Cpu,
                vk::PhysicalDeviceType::INTEGRATED_GPU => DeviceKind::IntegratedGpu,
                vk::PhysicalDeviceType::DISCRETE_GPU => DeviceKind::DiscreteGpu,
                _ => DeviceKind::Other,
            },
            opts,
        })
    }

    /// Records commands with `f`, submits them and waits.
    fn submit(&self, f: impl FnOnce(&ash::Device, vk::CommandBuffer)) -> Result<()> {
        let d = &self.device;
        unsafe {
            d.reset_command_buffer(self.cmd, vk::CommandBufferResetFlags::empty()).map_err(vk_err("reset"))?;
            d.begin_command_buffer(
                self.cmd,
                &vk::CommandBufferBeginInfo::default().flags(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT),
            )
            .map_err(vk_err("begin"))?;
            f(d, self.cmd);
            d.end_command_buffer(self.cmd).map_err(vk_err("end"))?;
            let cbs = [self.cmd];
            d.queue_submit(self.queue, &[vk::SubmitInfo::default().command_buffers(&cbs)], self.fence)
                .map_err(vk_err("submit"))?;
            d.wait_for_fences(&[self.fence], true, u64::MAX).map_err(vk_err("wait (device lost?)"))?;
            d.reset_fences(&[self.fence]).map_err(vk_err("reset fence"))?;
        }
        Ok(())
    }

    fn barrier(
        d: &ash::Device,
        c: vk::CommandBuffer,
        src: vk::PipelineStageFlags,
        dst: vk::PipelineStageFlags,
        sa: vk::AccessFlags,
        da: vk::AccessFlags,
    ) {
        let mb = [vk::MemoryBarrier::default().src_access_mask(sa).dst_access_mask(da)];
        unsafe { d.cmd_pipeline_barrier(c, src, dst, vk::DependencyFlags::empty(), &mb, &[], &[]) };
    }

    fn compute_barrier(d: &ash::Device, c: vk::CommandBuffer) {
        let cs = vk::PipelineStageFlags::COMPUTE_SHADER;
        Self::barrier(
            d,
            c,
            cs,
            cs,
            vk::AccessFlags::SHADER_WRITE,
            vk::AccessFlags::SHADER_READ | vk::AccessFlags::SHADER_WRITE,
        );
    }

    fn dispatch(&self, c: vk::CommandBuffer, k: usize, set: usize, threads: u32, params: [u32; 3]) {
        let mut pc = [0u8; 12];
        for (i, v) in params.iter().enumerate() {
            pc[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
        }
        self.dispatch_raw(c, k, set, threads, WG, &pc);
    }

    /// A leanVRF dispatch: the range lo..hi, the first unit or node, the thread count and the height.
    #[allow(clippy::too_many_arguments)]
    fn dispatch_vrf(&self, c: vk::CommandBuffer, k: usize, set: usize, lo: u64, hi: u64, first: u64, n: u32, h: u32) {
        let mut pc = [0u8; 32];
        pc[0..8].copy_from_slice(&lo.to_le_bytes());
        pc[8..16].copy_from_slice(&hi.to_le_bytes());
        pc[16..24].copy_from_slice(&first.to_le_bytes());
        pc[24..28].copy_from_slice(&n.to_le_bytes());
        pc[28..32].copy_from_slice(&h.to_le_bytes());
        self.dispatch_raw(c, k, set, n, if k == K_VRF_UNITS { VRF_WG } else { WG }, &pc);
    }

    fn dispatch_raw(&self, c: vk::CommandBuffer, k: usize, set: usize, threads: u32, wg: u32, pc: &[u8]) {
        let d = &self.device;
        let groups = threads.div_ceil(wg);
        let x = groups.min(32768);
        let y = groups.div_ceil(x);
        unsafe {
            d.cmd_bind_pipeline(c, vk::PipelineBindPoint::COMPUTE, self.pipes[k]);
            d.cmd_bind_descriptor_sets(c, vk::PipelineBindPoint::COMPUTE, self.playout, 0, &[self.sets[set]], &[]);
            d.cmd_push_constants(c, self.playout, vk::ShaderStageFlags::COMPUTE, 0, pc);
            d.cmd_dispatch(c, x, y, 1);
        }
    }

    /// Uploads the key's templates through the staging buffer, then wipes the host copies.
    fn set_key(&self, job: &XmssJob) -> Result<()> {
        let mut t = templates(job.seed(), job.public_param());
        self.upload_templates(&mut t, 0)
    }

    /// Uploads the leanVRF templates after the leanXMSS ones, as set_key does.
    fn set_vrf_key(&self, job: &VrfJob) -> Result<()> {
        let mut t = vrf_templates(job.seed());
        self.upload_templates(&mut t, 4)
    }

    /// Copies `t` to TMPL from template `at` on (interleaved first for that lane form), through the staging buffer,
    /// and wipes both host copies.
    fn upload_templates(&self, t: &mut [[u64; RATE_LANES]], at: usize) -> Result<()> {
        if self.opts.rotate == Rotate::Interleaved {
            for l in t.iter_mut().flatten() {
                *l = interleave(*l);
            }
        }
        let bytes = std::mem::size_of_val(t);
        let staging = &self.bufs[STAGING];
        unsafe { std::ptr::copy_nonoverlapping(t.as_ptr() as *const u8, staging.map, bytes) };
        wipe_mem(t.as_mut_ptr() as *mut u8, bytes);
        let dst_offset = (at * RATE_LANES * 8) as u64;
        let r = self.submit(|d, c| unsafe {
            d.cmd_copy_buffer(
                c,
                staging.buf,
                self.bufs[TMPL].buf,
                &[vk::BufferCopy { src_offset: 0, dst_offset, size: bytes as u64 }],
            )
        });
        wipe_mem(staging.map, bytes);
        r
    }

    /// Zeroes every device buffer on the GPU and the host-visible ones on the host.
    fn zero_all(&self) -> Result<()> {
        let r = self.submit(|d, c| unsafe {
            for x in &self.bufs[..READBACK] {
                d.cmd_fill_buffer(c, x.buf, 0, vk::WHOLE_SIZE, 0);
            }
        });
        for x in &self.bufs[READBACK..] {
            wipe_mem(x.map, x.size as usize);
        }
        r
    }

    /// Zeroes everything, then reads every device byte back and counts the nonzero ones (0 expected).
    pub fn wipe_check(&mut self) -> Result<usize> {
        self.zero_all()?;
        let staging = &self.bufs[STAGING];
        let mut nz = 0;
        for x in &self.bufs[..READBACK] {
            let mut off = 0;
            while off < x.size {
                let len = (x.size - off).min(staging.size);
                self.submit(|d, c| unsafe {
                    d.cmd_copy_buffer(
                        c,
                        x.buf,
                        staging.buf,
                        &[vk::BufferCopy { src_offset: off, dst_offset: 0, size: len }],
                    );
                    Self::barrier(
                        d,
                        c,
                        vk::PipelineStageFlags::TRANSFER,
                        vk::PipelineStageFlags::HOST,
                        vk::AccessFlags::TRANSFER_WRITE,
                        vk::AccessFlags::HOST_READ,
                    );
                })?;
                let s = unsafe { std::slice::from_raw_parts(staging.map, len as usize) };
                nz += s.iter().filter(|&&v| v != 0).count();
                off += len;
            }
        }
        wipe_mem(staging.map, staging.size as usize);
        Ok(nz)
    }

    /// leanVRF units per submit: a power of two whose units fit L, whose next height fits A, and whose cached
    /// nodes fit the staging buffer.
    fn vrf_max_units(&self) -> u64 {
        let fit = (self.bufs[L].size / 40).min(self.bufs[A].size / 20).min(self.bufs[STAGING].size / 40);
        if fit == 0 { 0 } else { 1 << fit.ilog2() }
    }
}

impl SubtreeBackend for Vulkan {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            kind: "vulkan",
            device: self.name.clone(),
            device_kind: self.device_kind,
            xmss: true,
            vrf: true,
            vrf_auto_on_device: self.device_kind == DeviceKind::DiscreteGpu,
        }
    }

    fn xmss_subtree_roots(&mut self, job: &XmssJob, js: Range<u32>, out: &mut [XmssDigest]) -> Result<()> {
        job.check(&js, out.len())?;
        self.set_key(job)?;
        let per = self.batch >> XMSS_CACHED_LEVEL;
        let count = js.len() as u32;
        let mut done = 0;
        while done < count {
            let nodes = (count - done).min(per);
            let n = nodes << XMSS_CACHED_LEVEL;
            let first = (js.start + done) << XMSS_CACHED_LEVEL;
            self.submit(|d, c| unsafe {
                let cs = vk::PipelineStageFlags::COMPUTE_SHADER;
                self.dispatch(c, K_SECRETS, 0, n, [first, n, 0]);
                Self::compute_barrier(d, c);
                self.dispatch(c, K_CHAINS, 0, n * V, [first, n, 0]);
                Self::compute_barrier(d, c);
                self.dispatch(c, K_LEAVES, 0, n, [first, n, 0]);
                Self::compute_barrier(d, c);
                for level in 1..=XMSS_CACHED_LEVEL {
                    // Level 1 reads L into A, then A into B and B into A; level 10 ends in B.
                    let set = if level == 1 {
                        1
                    } else if level % 2 == 0 {
                        2
                    } else {
                        3
                    };
                    self.dispatch(c, K_NODES, set, n >> level, [first >> level, n >> level, level]);
                    Self::compute_barrier(d, c);
                }
                Self::barrier(
                    d,
                    c,
                    cs,
                    vk::PipelineStageFlags::TRANSFER,
                    vk::AccessFlags::SHADER_WRITE,
                    vk::AccessFlags::TRANSFER_READ,
                );
                d.cmd_copy_buffer(
                    c,
                    self.bufs[B].buf,
                    self.bufs[READBACK].buf,
                    &[vk::BufferCopy { src_offset: 0, dst_offset: 0, size: u64::from(nodes) * 20 }],
                );
                Self::barrier(
                    d,
                    c,
                    vk::PipelineStageFlags::TRANSFER,
                    vk::PipelineStageFlags::HOST,
                    vk::AccessFlags::TRANSFER_WRITE,
                    vk::AccessFlags::HOST_READ,
                );
            })?;
            let src = unsafe { std::slice::from_raw_parts(self.bufs[READBACK].map, nodes as usize * 20) };
            for (o, s) in out[done as usize..].iter_mut().zip(src.as_chunks::<20>().0) {
                o.copy_from_slice(s);
            }
            done += nodes;
        }
        Ok(())
    }

    fn vrf_subtree_roots(&mut self, job: &VrfJob, js: Range<u64>, out: &mut [VrfValue]) -> Result<()> {
        job.check(&js, out.len())?;
        self.set_vrf_key(job)?;
        let (lo, hi) = (u64::from(*job.slots().start()), u64::from(*job.slots().end()) + 1);
        let h = job.level().min(VRF_BATCH_LOG);
        let up = job.level() - h;
        // Units go to L (40 bytes each), the heights above to A and B (half as many), the result to staging.
        let max_units = self.vrf_max_units();
        let per = max_units >> up;
        if per == 0 {
            return Err(Error::Device("vulkan: buffers too small for this VRF level".into()));
        }
        let count = js.end - js.start;
        let mut done = 0;
        while done < count {
            let nodes = (count - done).min(per);
            let n = (nodes << up) as u32;
            let first_u = (js.start + done) << up;
            // Level 1 reads L into A, then A into B and B into A, as the leanXMSS nodes.
            let result = if up == 0 {
                L
            } else if up % 2 == 1 {
                A
            } else {
                B
            };
            let bytes = nodes * 40;
            self.submit(|d, c| unsafe {
                let cs = vk::PipelineStageFlags::COMPUTE_SHADER;
                self.dispatch_vrf(c, K_VRF_UNITS, 0, lo, hi, first_u, n, h);
                Self::compute_barrier(d, c);
                for z in 1..=up {
                    let set = if z == 1 {
                        1
                    } else if z % 2 == 0 {
                        2
                    } else {
                        3
                    };
                    self.dispatch_vrf(c, K_VRF_NODES, set, lo, hi, first_u >> z, n >> z, h + z);
                    Self::compute_barrier(d, c);
                }
                Self::barrier(
                    d,
                    c,
                    cs,
                    vk::PipelineStageFlags::TRANSFER,
                    vk::AccessFlags::SHADER_WRITE,
                    vk::AccessFlags::TRANSFER_READ,
                );
                d.cmd_copy_buffer(
                    c,
                    self.bufs[result].buf,
                    self.bufs[STAGING].buf,
                    &[vk::BufferCopy { src_offset: 0, dst_offset: 0, size: bytes }],
                );
                Self::barrier(
                    d,
                    c,
                    vk::PipelineStageFlags::TRANSFER,
                    vk::PipelineStageFlags::HOST,
                    vk::AccessFlags::TRANSFER_WRITE,
                    vk::AccessFlags::HOST_READ,
                );
            })?;
            let src = unsafe { std::slice::from_raw_parts(self.bufs[STAGING].map, bytes as usize) };
            for (o, s) in out[done as usize..].iter_mut().zip(src.as_chunks::<40>().0) {
                o.copy_from_slice(s);
            }
            done += nodes;
        }
        Ok(())
    }

    fn preferred_vrf_nodes(&self, job: &VrfJob) -> u64 {
        self.vrf_max_units() >> (job.level() - job.level().min(VRF_BATCH_LOG))
    }

    fn wipe(&mut self) -> Result<()> {
        self.zero_all()
    }

    fn preferred_xmss_nodes(&self) -> u32 {
        self.batch >> XMSS_CACHED_LEVEL
    }
}

impl Drop for Vulkan {
    fn drop(&mut self) {
        let _ = self.zero_all();
        let d = &self.device;
        unsafe {
            d.device_wait_idle().ok();
            for x in &self.bufs {
                if !x.map.is_null() {
                    d.unmap_memory(x.mem);
                }
                d.destroy_buffer(x.buf, None);
                d.free_memory(x.mem, None);
            }
            d.destroy_fence(self.fence, None);
            d.destroy_command_pool(self.cpool, None);
            d.destroy_descriptor_pool(self.dpool, None);
            for p in self.pipes {
                d.destroy_pipeline(p, None);
            }
            d.destroy_pipeline_layout(self.playout, None);
            d.destroy_descriptor_set_layout(self.dsl, None);
            d.destroy_device(None);
            self.instance.destroy_instance(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = include_str!("../shaders/xmss.comp");

    #[test]
    fn options_parse_and_describe() {
        assert_eq!(KernelOptions::parse(None, None).unwrap(), KernelOptions::DEFAULT);
        assert_eq!(KernelOptions::DEFAULT, KernelOptions { rotate: Rotate::Interleaved, rounds_loop: true });
        assert_eq!(KernelOptions::DEFAULT.describe(), "rotate interleaved | rounds loop");
        let o = KernelOptions::parse(Some("plain"), Some("unroll")).unwrap();
        assert_eq!(o, KernelOptions { rotate: Rotate::Plain, rounds_loop: false });
        assert_eq!(o.describe(), "rotate plain | rounds unroll");
        assert_eq!(KernelOptions::parse(Some("halves"), Some("unroll")).unwrap().rotate, Rotate::Halves);
        assert!(KernelOptions::parse(Some("funnel"), None).is_err());
        assert!(KernelOptions::parse(None, Some("full")).is_err());
    }

    #[test]
    fn every_variant_has_its_own_shaders() {
        let all = KernelOptions::all();
        assert_eq!(all.len(), SPV.len());
        assert_eq!(all[0], KernelOptions::DEFAULT);
        let mut seen: Vec<usize> = all.iter().map(|o| o.index()).collect();
        seen.sort();
        assert_eq!(seen, (0..SPV.len()).collect::<Vec<_>>());
    }

    #[test]
    fn interleave_splits_even_and_odd_bits() {
        assert_eq!(interleave(0), 0);
        assert_eq!(interleave(1), 1);
        assert_eq!(interleave(2), 1 << 32);
        assert_eq!(interleave(u64::MAX), u64::MAX);
        assert_eq!(interleave(0x8000_0000_0000_0000), 0x8000_0000_0000_0000);
        assert_eq!(interleave(0x4000_0000_0000_0000), 0x0000_0000_8000_0000);
    }

    /// The shader's interleaved round constants are its 64-bit ones interleaved.
    #[test]
    fn shader_round_constants_agree() {
        let table = |start: &str| -> Vec<u64> {
            let at = SOURCE.find(start).unwrap_or_else(|| panic!("no {start}"));
            let body = &SOURCE[at + start.len()..];
            let body = &body[..body.find(");").unwrap()];
            body.split(|c: char| !c.is_ascii_hexdigit() && c != 'x')
                .filter_map(|w| w.strip_prefix("0x"))
                .map(|h| u64::from_str_radix(h, 16).unwrap())
                .collect()
        };
        let rc = table("const uint64_t RC[24] = uint64_t[24](");
        let rci = table("const uvec2 RC[24] = uvec2[24](");
        assert_eq!((rc.len(), rci.len()), (24, 48));
        for r in 0..24 {
            assert_eq!(interleave(rc[r]), (rci[2 * r + 1] << 32) | rci[2 * r], "round {r}");
        }
    }
}
