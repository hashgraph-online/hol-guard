use crate::ResourceLimits;
use std::io;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
type Resource = libc::__rlimit_resource_t;
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
type Resource = libc::c_int;

pub(crate) struct Limit {
    kind: Resource,
    value: libc::rlimit,
    enabled: bool,
    required: bool,
}
pub(crate) type Limits = [Limit; 6];

pub(crate) fn process_ceiling(additional: u64) -> io::Result<u64> {
    // An inherited unlimited allowance stays unlimited; adding a live process
    // count would overflow and scanning the host cannot change this result.
    if additional == libc::RLIM_INFINITY {
        return Ok(libc::RLIM_INFINITY);
    }
    #[cfg(target_os = "linux")]
    let count = {
        use std::os::unix::fs::MetadataExt;
        let uid = unsafe { libc::getuid() };
        let mut count = 0u64;
        for entry in std::fs::read_dir("/proc")? {
            let entry = entry?;
            if !entry
                .file_name()
                .as_encoded_bytes()
                .iter()
                .all(u8::is_ascii_digit)
            {
                continue;
            }
            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            if metadata.uid() != uid {
                continue;
            }
            let tasks = match std::fs::read_dir(entry.path().join("task")) {
                Ok(tasks) => tasks,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            for task in tasks {
                let task = task?;
                if task
                    .file_name()
                    .as_encoded_bytes()
                    .iter()
                    .all(u8::is_ascii_digit)
                {
                    count += 1;
                }
                if count > 1_048_576 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "process count budget exceeded",
                    ));
                }
            }
        }
        if count == 0 {
            return Err(crate::bound_fs::changed());
        }
        count
    };
    #[cfg(target_os = "macos")]
    let count = {
        #[link(name = "proc")]
        unsafe extern "C" {
            fn proc_listpids(kind: u32, uid: u32, buffer: *mut libc::c_void, bytes: i32) -> i32;
        }
        let uid = unsafe { libc::getuid() };
        let bytes = unsafe { proc_listpids(5, uid, std::ptr::null_mut(), 0) };
        if bytes <= 0 || bytes > 4 * 1_048_576 {
            return Err(crate::bound_fs::changed());
        }
        let mut pids = vec![0i32; bytes as usize / std::mem::size_of::<i32>() + 64];
        let read = unsafe {
            proc_listpids(
                5,
                uid,
                pids.as_mut_ptr().cast(),
                (pids.len() * std::mem::size_of::<i32>()) as i32,
            )
        };
        if read <= 0 || read as usize >= pids.len() * std::mem::size_of::<i32>() {
            return Err(crate::bound_fs::changed());
        }
        pids[..read as usize / std::mem::size_of::<i32>()]
            .iter()
            .filter(|pid| **pid > 0)
            .count() as u64
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let count = return Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "native process counting unavailable",
    ));
    count
        .checked_add(additional)
        .ok_or_else(crate::bound_fs::changed)
}

pub(crate) fn prepare(
    resources: ResourceLimits,
    node: bool,
    absolute_processes: bool,
) -> io::Result<Limits> {
    prepare_with(resources, node, absolute_processes, true)
}

pub(crate) fn prepare_restricted(resources: ResourceLimits, node: bool) -> io::Result<Limits> {
    prepare_with(resources, node, true, false)
}

fn prepare_with(
    resources: ResourceLimits,
    node: bool,
    absolute_processes: bool,
    require_all: bool,
) -> io::Result<Limits> {
    let processes = if absolute_processes {
        resources.processes
    } else {
        process_ceiling(resources.processes)?
    };
    #[cfg(target_os = "linux")]
    let address_space = if node {
        16 * 1024 * 1024 * 1024
    } else {
        resources.memory_bytes
    };
    #[cfg(not(target_os = "linux"))]
    let address_space = resources.memory_bytes;
    let values = [
        (libc::RLIMIT_CPU, resources.cpu_seconds),
        (libc::RLIMIT_AS, address_space),
        (libc::RLIMIT_FSIZE, resources.file_bytes),
        (libc::RLIMIT_NOFILE, resources.open_files),
        (libc::RLIMIT_NPROC, processes),
        (libc::RLIMIT_DATA, resources.memory_bytes),
    ];
    let mut limits = values.map(|(kind, value)| Limit {
        kind,
        value: libc::rlimit {
            rlim_cur: value as libc::rlim_t,
            rlim_max: value as libc::rlim_t,
        },
        enabled: true,
        required: require_all
            || (cfg!(target_os = "linux")
                && node
                && matches!(kind, libc::RLIMIT_AS | libc::RLIMIT_DATA)),
    });
    limits[5].enabled = cfg!(target_os = "linux") && node;
    for limit in &mut limits {
        if !limit.enabled {
            continue;
        }
        let mut current = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit(limit.kind, &mut current) } != 0 {
            if limit.required {
                return Err(io::Error::last_os_error());
            }
            limit.enabled = false;
            continue;
        }
        limit.value.rlim_max = limit.value.rlim_max.min(current.rlim_max);
        limit.value.rlim_cur = limit
            .value
            .rlim_cur
            .min(current.rlim_cur)
            .min(limit.value.rlim_max);
    }
    Ok(limits)
}
/// No allocations, locks or formatting after fork.
pub(crate) unsafe fn apply(limits: &Limits) -> bool {
    for limit in limits {
        if !limit.enabled {
            continue;
        }
        let failed = unsafe { libc::setrlimit(limit.kind, &limit.value) } != 0;
        if !limit.required {
            continue;
        }
        if failed {
            return false;
        }
        let mut actual = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit(limit.kind, &mut actual) } != 0
            || actual.rlim_cur > limit.value.rlim_cur
            || actual.rlim_max > limit.value.rlim_max
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resources() -> ResourceLimits {
        ResourceLimits {
            cpu_seconds: 1200,
            memory_bytes: 4 * 1024 * 1024 * 1024,
            file_bytes: 256 * 1024 * 1024,
            open_files: 64,
            processes: 4096,
        }
    }

    #[test]
    fn strict_launches_keep_every_enabled_limit_required() {
        let limits = prepare(resources(), true, true).unwrap();
        assert!(limits
            .iter()
            .filter(|limit| limit.enabled)
            .all(|limit| limit.required));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restricted_node_headroom_requires_both_memory_limits() {
        let limits = prepare_restricted(resources(), true).unwrap();
        for kind in [libc::RLIMIT_DATA, libc::RLIMIT_AS] {
            let limit = limits.iter().find(|limit| limit.kind == kind).unwrap();
            assert!(limit.enabled && limit.required);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restricted_node_child_has_both_memory_limits() {
        let limits = prepare_restricted(resources(), true).unwrap();
        let expected = [
            limits[1].value.rlim_cur / 1024,
            limits[5].value.rlim_cur / 1024,
        ];
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", "ulimit -v; ulimit -d"]);
        crate::configure_restricted_session(&mut command, resources(), true).unwrap();
        let output = command.output().unwrap();
        assert!(output.status.success());
        let actual: Vec<u64> = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| line.parse().unwrap())
            .collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn restricted_limits_never_raise_inherited_bounds() {
        for node in [false, true] {
            let limits = prepare_restricted(resources(), node).unwrap();
            for limit in limits.iter().filter(|limit| limit.enabled) {
                let mut current: libc::rlimit = unsafe { std::mem::zeroed() };
                assert_eq!(unsafe { libc::getrlimit(limit.kind, &mut current) }, 0);
                assert!(limit.value.rlim_cur <= current.rlim_cur);
                assert!(limit.value.rlim_max <= current.rlim_max);
                assert!(limit.value.rlim_cur <= limit.value.rlim_max);
            }
        }
    }

    #[test]
    fn required_limits_reject_kernel_failure() {
        let mut limits: Limits = std::array::from_fn(|_| Limit {
            kind: 9999,
            value: libc::rlimit {
                rlim_cur: 1,
                rlim_max: 1,
            },
            enabled: false,
            required: true,
        });
        limits[0].enabled = true;
        assert!(!unsafe { apply(&limits) });
        limits[0].required = false;
        assert!(unsafe { apply(&limits) });
    }

    #[test]
    fn restricted_session_preserves_spawn_errors() {
        let scratch = tempfile::tempdir().unwrap();
        let mut command = std::process::Command::new(scratch.path().join("absent-program"));
        crate::configure_restricted_session(&mut command, resources(), false).unwrap();
        assert_eq!(command.spawn().unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn restricted_session_applies_limits_only_to_the_child() {
        let expected = prepare_restricted(resources(), false).unwrap()[3]
            .value
            .rlim_cur;
        let mut before: libc::rlimit = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut before) },
            0
        );
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", "ulimit -n"]);
        crate::configure_restricted_session(&mut command, resources(), false).unwrap();
        let output = command.output().unwrap();
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8(output.stdout).unwrap().trim(),
            expected.to_string()
        );
        let mut after: libc::rlimit = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut after) },
            0
        );
        assert_eq!(
            (before.rlim_cur, before.rlim_max),
            (after.rlim_cur, after.rlim_max)
        );
    }
}
