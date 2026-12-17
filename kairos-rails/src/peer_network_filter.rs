//! Mandatory Linux socket/I/O-ring syscall confinement for the explicitly
//! trusted extractor or fixed worker and their children. This is not a
//! filesystem sandbox or a claim to prevent every indirect information flow
//! through shared files.
use std::io;

pub(crate) const SUPPORTED: bool = cfg!(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
));

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
pub(crate) struct NetworkFilter {
    instructions: Vec<libc::sock_filter>,
}
#[cfg(not(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
)))]
pub(crate) struct NetworkFilter;

impl NetworkFilter {
    /// Build BPF before fork: installation performs no heap allocation in the
    /// multithreaded process's pre_exec child. Unsupported kernels fail closed.
    pub(crate) fn new() -> io::Result<Self> {
        #[cfg(all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        ))]
        {
            // Stable Linux seccomp/BPF UAPI constants, audited by architecture.
            const LOAD_WORD_ABSOLUTE: u16 = 0x20;
            const JUMP_EQUAL: u16 = 0x15;
            const JUMP_GREATER_EQUAL: u16 = 0x35;
            const RETURN: u16 = 0x06;
            const KILL_PROCESS: u32 = 0x8000_0000;
            const ERRNO: u32 = 0x0005_0000;
            const ALLOW: u32 = 0x7fff_0000;
            #[cfg(target_arch = "x86_64")]
            const ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
            #[cfg(target_arch = "aarch64")]
            const ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64
            #[cfg(target_arch = "riscv64")]
            const ARCH: u32 = 0xc000_00f3; // AUDIT_ARCH_RISCV64
            let instruction = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
            let mut instructions = vec![
                instruction(LOAD_WORD_ABSOLUTE, 0, 0, 4), // seccomp_data.arch
                instruction(JUMP_EQUAL, 1, 0, ARCH),
                instruction(RETURN, 0, 0, KILL_PROCESS),
                instruction(LOAD_WORD_ABSOLUTE, 0, 0, 0), // seccomp_data.nr
            ];
            // x32 uses the same audit architecture with bit30 in syscall nr.
            // Reject it and unknown high-number ABIs instead of leaving a gap.
            instructions.push(instruction(JUMP_GREATER_EQUAL, 0, 1, 0x4000_0000));
            instructions.push(instruction(RETURN, 0, 0, KILL_PROCESS));
            for number in [
                libc::SYS_socket,
                libc::SYS_socketpair,
                libc::SYS_connect,
                libc::SYS_bind,
                libc::SYS_listen,
                libc::SYS_accept,
                libc::SYS_accept4,
                libc::SYS_sendto,
                libc::SYS_recvfrom,
                libc::SYS_sendmsg,
                libc::SYS_recvmsg,
                libc::SYS_recvmmsg,
                libc::SYS_sendmmsg,
                libc::SYS_shutdown,
                // Alternative submission paths, process inspection and fd
                // reacquisition cannot bypass the socket syscall restriction.
                libc::SYS_io_uring_setup,
                libc::SYS_io_uring_enter,
                libc::SYS_io_uring_register,
                libc::SYS_ptrace,
                libc::SYS_process_vm_readv,
                libc::SYS_process_vm_writev,
                libc::SYS_pidfd_getfd,
                libc::SYS_bpf,
                libc::SYS_setns,
                libc::SYS_unshare,
            ] {
                instructions.push(instruction(JUMP_EQUAL, 0, 1, number as u32));
                instructions.push(instruction(RETURN, 0, 0, ERRNO | libc::EPERM as u32));
            }
            instructions.push(instruction(RETURN, 0, 0, ALLOW));
            Ok(Self { instructions })
        }
        #[cfg(not(all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        )))]
        {
            Err(io::Error::from_raw_os_error(libc::ENOTSUP))
        }
    }
    /// Call solely in the owned pre_exec child. All inherited descriptors above
    /// stderr close on exec, except the explicitly sealed executable memfd.
    #[cfg(target_os = "linux")]
    pub(crate) fn install(&self, executable_fd: i32) -> io::Result<()> {
        #[cfg(all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        ))]
        unsafe {
            const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2;
            if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, CLOSE_RANGE_CLOEXEC) != 0 {
                return Err(io::Error::last_os_error());
            }
            if executable_fd >= 3 && libc::fcntl(executable_fd, libc::F_SETFD, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            let program = libc::sock_fprog {
                len: self.instructions.len() as u16,
                filter: self.instructions.as_ptr() as *mut libc::sock_filter,
            };
            const SECCOMP_MODE_FILTER: libc::c_ulong = 2;
            if libc::prctl(libc::PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
        #[cfg(not(all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        )))]
        {
            let _ = executable_fd;
            Err(io::Error::from_raw_os_error(libc::ENOTSUP))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_flag_matches_expected_linux_architectures() {
        let expected = cfg!(all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        ));
        assert_eq!(SUPPORTED, expected);

        #[cfg(not(all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        )))]
        {
            let Err(err) = NetworkFilter::new() else {
                panic!("unsupported target must fail closed");
            };
            assert_eq!(err.raw_os_error(), Some(libc::ENOTSUP));
            #[cfg(target_os = "linux")]
            {
                let Err(install_err) = NetworkFilter.install(-1) else {
                    panic!("unsupported Linux arch must fail closed on install");
                };
                assert_eq!(install_err.raw_os_error(), Some(libc::ENOTSUP));
            }
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    mod linux_supported_tests {
        use super::*;

        #[cfg(target_arch = "x86_64")]
        const EXPECTED_ARCH: u32 = 0xc000_003e;
        #[cfg(target_arch = "aarch64")]
        const EXPECTED_ARCH: u32 = 0xc000_00b7;
        #[cfg(target_arch = "riscv64")]
        const EXPECTED_ARCH: u32 = 0xc000_00f3;

        const KILL_PROCESS: u32 = 0x8000_0000;
        const ALLOW: u32 = 0x7fff_0000;

        fn eval_bpf(instructions: &[libc::sock_filter], nr: u32, arch: u32) -> u32 {
            let mut pc = 0usize;
            let mut acc = 0u32;
            for _ in 0..=instructions.len() {
                let insn = instructions[pc];
                match insn.code {
                    0x20 => {
                        acc = match insn.k {
                            0 => nr,
                            4 => arch,
                            other => panic!("unexpected seccomp_data offset {other}"),
                        };
                        pc += 1;
                    }
                    0x15 => {
                        let offset = if acc == insn.k { insn.jt } else { insn.jf };
                        pc += 1 + usize::from(offset);
                    }
                    0x35 => {
                        let offset = if acc >= insn.k { insn.jt } else { insn.jf };
                        pc += 1 + usize::from(offset);
                    }
                    0x06 => return insn.k,
                    other => panic!("unexpected BPF opcode 0x{other:02x}"),
                }
            }
            panic!("BPF program did not terminate");
        }

        #[test]
        fn bpf_program_enforces_audit_arch_abi_bound_and_all_24_denied_syscalls() {
            let Ok(filter) = NetworkFilter::new() else {
                panic!("supported Linux architecture must build NetworkFilter");
            };
            const {
                assert!(SUPPORTED);
            }
            assert_eq!(filter.instructions.len(), 55);
            assert!(u16::try_from(filter.instructions.len()).is_ok());
            assert_eq!(filter.instructions[0].code, 0x20);
            assert_eq!(filter.instructions[0].k, 4);
            assert_eq!(filter.instructions[1].code, 0x15);
            assert_eq!(filter.instructions[1].k, EXPECTED_ARCH);
            assert_eq!(filter.instructions[2].k, KILL_PROCESS);
            assert_eq!(filter.instructions[54].code, 0x06);
            assert_eq!(filter.instructions[54].k, ALLOW);

            let eperm = 0x0005_0000 | (libc::EPERM as u32);
            for denied in [
                libc::SYS_socket,
                libc::SYS_socketpair,
                libc::SYS_connect,
                libc::SYS_bind,
                libc::SYS_listen,
                libc::SYS_accept,
                libc::SYS_accept4,
                libc::SYS_sendto,
                libc::SYS_recvfrom,
                libc::SYS_sendmsg,
                libc::SYS_recvmsg,
                libc::SYS_recvmmsg,
                libc::SYS_sendmmsg,
                libc::SYS_shutdown,
                libc::SYS_io_uring_setup,
                libc::SYS_io_uring_enter,
                libc::SYS_io_uring_register,
                libc::SYS_ptrace,
                libc::SYS_process_vm_readv,
                libc::SYS_process_vm_writev,
                libc::SYS_pidfd_getfd,
                libc::SYS_bpf,
                libc::SYS_setns,
                libc::SYS_unshare,
            ] {
                assert_eq!(
                    eval_bpf(&filter.instructions, denied as u32, EXPECTED_ARCH),
                    eperm,
                    "syscall {denied} must fail with EPERM"
                );
            }

            for allowed in [
                libc::SYS_read,
                libc::SYS_write,
                libc::SYS_close,
                libc::SYS_exit_group,
                libc::SYS_close_range,
            ] {
                assert_eq!(
                    eval_bpf(&filter.instructions, allowed as u32, EXPECTED_ARCH),
                    ALLOW,
                    "syscall {allowed} must be allowed"
                );
            }

            for high_abi in [0x4000_0000u32, 0x4000_0001u32, u32::MAX] {
                assert_eq!(
                    eval_bpf(&filter.instructions, high_abi, EXPECTED_ARCH),
                    KILL_PROCESS,
                    "high ABI syscall 0x{high_abi:x} must kill process"
                );
            }

            for other_arch in [
                0xc000_003e, // AUDIT_ARCH_X86_64
                0xc000_00b7, // AUDIT_ARCH_AARCH64
                0xc000_00f3, // AUDIT_ARCH_RISCV64
                0x4000_0003, // AUDIT_ARCH_I386
                0x0000_0000,
            ] {
                if other_arch != EXPECTED_ARCH {
                    assert_eq!(
                        eval_bpf(&filter.instructions, libc::SYS_read as u32, other_arch),
                        KILL_PROCESS,
                        "mismatched audit arch 0x{other_arch:x} must kill process"
                    );
                }
            }
        }

        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        #[test]
        fn generic_linux_unistd_syscall_numbers_match_aarch64_and_riscv64() {
            assert_eq!(libc::SYS_unshare, 97);
            assert_eq!(libc::SYS_ptrace, 117);
            assert_eq!(libc::SYS_socket, 198);
            assert_eq!(libc::SYS_socketpair, 199);
            assert_eq!(libc::SYS_bind, 200);
            assert_eq!(libc::SYS_listen, 201);
            assert_eq!(libc::SYS_accept, 202);
            assert_eq!(libc::SYS_connect, 203);
            assert_eq!(libc::SYS_sendto, 206);
            assert_eq!(libc::SYS_recvfrom, 207);
            assert_eq!(libc::SYS_shutdown, 210);
            assert_eq!(libc::SYS_sendmsg, 211);
            assert_eq!(libc::SYS_recvmsg, 212);
            assert_eq!(libc::SYS_accept4, 242);
            assert_eq!(libc::SYS_recvmmsg, 243);
            assert_eq!(libc::SYS_setns, 268);
            assert_eq!(libc::SYS_sendmmsg, 269);
            assert_eq!(libc::SYS_process_vm_readv, 270);
            assert_eq!(libc::SYS_process_vm_writev, 271);
            assert_eq!(libc::SYS_bpf, 280);
            assert_eq!(libc::SYS_io_uring_setup, 425);
            assert_eq!(libc::SYS_io_uring_enter, 426);
            assert_eq!(libc::SYS_io_uring_register, 427);
            assert_eq!(libc::SYS_close_range, 436);
            assert_eq!(libc::SYS_pidfd_getfd, 438);
        }
    }
}
