//! Whether a running process is a given program signed by a given Apple
//! Developer ID team.
//!
//! An executable's name and the environment markers a command inherits are
//! both chosen by whoever runs it, so neither proves which program a process
//! is. The kernel-tracked code signature of the running image does: a copied
//! or renamed binary keeps its own signer, and an unsigned one has none.
//! Only macOS can answer; every other platform reports `false`.

/// `true` only when `pid` is running code that is valid right now, carries
/// signing identifier `identifier`, and whose leaf certificate belongs to
/// Developer ID team `team`. The identifier pins the product: one publisher
/// can sign several programs, and only the named one is accepted.
#[cfg(target_os = "macos")]
pub fn process_signed_as(pid: i64, identifier: &str, team: &str) -> bool {
    if !valid_team(team) || !valid_identifier(identifier) {
        return false;
    }
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    if pid <= 1 {
        return false;
    }
    let requirement = format!(
        "identifier \"{identifier}\" and anchor apple generic and certificate leaf[subject.OU] = \"{team}\""
    );
    unsafe { macos::check(pid, &requirement) }
}

#[cfg(not(target_os = "macos"))]
pub fn process_signed_as(_pid: i64, _identifier: &str, _team: &str) -> bool {
    false
}

/// Verify an Apple-signed system utility by its running image, not the
/// process name. Third-party and unsigned wrappers cannot choose policy.
#[cfg(target_os = "macos")]
pub fn process_apple_system_program(pid: i64, name: &str) -> bool {
    if !valid_identifier(name) {
        return false;
    }
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    if pid <= 1 {
        return false;
    }
    let requirement = format!("identifier \"com.apple.{name}\" and anchor apple");
    unsafe { macos::check(pid, &requirement) }
}

#[cfg(not(target_os = "macos"))]
pub fn process_apple_system_program(_pid: i64, _name: &str) -> bool {
    false
}

/// A Developer ID team identifier is ten upper-case letters and digits. Any
/// other text never reaches the requirement language. The signature check is
/// macOS-only, so other production builds omit this helper; tests still cover it.
#[cfg(any(target_os = "macos", test))]
fn valid_team(team: &str) -> bool {
    team.len() == 10
        && team
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
}

/// A signing identifier is a reverse-DNS style name: letters, digits, `.`,
/// `-` and `_`, at most 128 bytes. Any other text never reaches the
/// requirement language.
#[cfg(any(target_os = "macos", test))]
fn valid_identifier(identifier: &str) -> bool {
    !identifier.is_empty()
        && identifier.len() <= 128
        && identifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{c_void, CString};

    type CfType = *const c_void;
    const CF_NUMBER_SINT32: isize = 3;
    const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const SEC_CS_DEFAULT_FLAGS: u32 = 0;
    /// `kSecCSNoNetworkAccess`: never wait on a revocation lookup.
    const SEC_CS_NO_NETWORK_ACCESS: u32 = 1 << 29;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;
        fn CFNumberCreate(allocator: CfType, kind: isize, value: *const c_void) -> CfType;
        fn CFDictionaryCreate(
            allocator: CfType,
            keys: *const CfType,
            values: *const CfType,
            count: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CfType;
        fn CFStringCreateWithCString(allocator: CfType, text: *const i8, encoding: u32) -> CfType;
        fn CFRelease(value: CfType);
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecGuestAttributePid: CfType;
        fn SecCodeCopyGuestWithAttributes(
            host: CfType,
            attributes: CfType,
            flags: u32,
            guest: *mut CfType,
        ) -> i32;
        fn SecRequirementCreateWithString(
            text: CfType,
            flags: u32,
            requirement: *mut CfType,
        ) -> i32;
        fn SecCodeCheckValidity(code: CfType, flags: u32, requirement: CfType) -> i32;
    }

    /// Releases a Core Foundation object when it leaves scope.
    struct Owned(CfType);

    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    pub(super) unsafe fn check(pid: i32, requirement: &str) -> bool {
        let Ok(text) = CString::new(requirement) else {
            return false;
        };
        let number = Owned(unsafe {
            CFNumberCreate(
                std::ptr::null(),
                CF_NUMBER_SINT32,
                (&pid as *const i32).cast(),
            )
        });
        if number.0.is_null() {
            return false;
        }
        let keys = [unsafe { kSecGuestAttributePid }];
        let values = [number.0];
        let attributes = Owned(unsafe {
            CFDictionaryCreate(
                std::ptr::null(),
                keys.as_ptr(),
                values.as_ptr(),
                1,
                std::ptr::addr_of!(kCFTypeDictionaryKeyCallBacks),
                std::ptr::addr_of!(kCFTypeDictionaryValueCallBacks),
            )
        });
        if attributes.0.is_null() {
            return false;
        }
        let mut code: CfType = std::ptr::null();
        let status = unsafe {
            SecCodeCopyGuestWithAttributes(
                std::ptr::null(),
                attributes.0,
                SEC_CS_DEFAULT_FLAGS,
                &mut code,
            )
        };
        let code = Owned(code);
        if status != 0 || code.0.is_null() {
            return false;
        }
        let source = Owned(unsafe {
            CFStringCreateWithCString(std::ptr::null(), text.as_ptr(), CF_STRING_ENCODING_UTF8)
        });
        if source.0.is_null() {
            return false;
        }
        let mut compiled: CfType = std::ptr::null();
        let status = unsafe {
            SecRequirementCreateWithString(source.0, SEC_CS_DEFAULT_FLAGS, &mut compiled)
        };
        let compiled = Owned(compiled);
        if status != 0 || compiled.0.is_null() {
            return false;
        }
        unsafe { SecCodeCheckValidity(code.0, SEC_CS_NO_NETWORK_ACCESS, compiled.0) == 0 }
    }
}

#[cfg(test)]
mod tests {
    use super::{process_signed_as, valid_identifier, valid_team};

    #[test]
    fn only_a_ten_character_team_identifier_is_accepted() {
        assert!(valid_team("ABCDE12345"));
        for team in ["", "abcde12345", "ABCDE1234", "ABCDE123456", "ABCDE\"1234"] {
            assert!(!valid_team(team), "{team}");
        }
    }

    #[test]
    fn only_a_plain_signing_identifier_is_accepted() {
        for identifier in ["devin", "com.example.agent", "agent_cli-2"] {
            assert!(valid_identifier(identifier), "{identifier}");
        }
        let long = "a".repeat(129);
        for identifier in ["", "de vin", "devin\"", "devin\\", "a/b", long.as_str()] {
            assert!(!valid_identifier(identifier), "{identifier}");
        }
    }

    #[test]
    fn this_test_process_is_not_signed_as_an_unrelated_program() {
        let me = i64::from(std::process::id());
        assert!(!process_signed_as(me, "devin", "ABCDE12345"));
        assert!(!process_signed_as(1, "devin", "ABCDE12345"));
        assert!(!process_signed_as(-5, "devin", "ABCDE12345"));
        assert!(!process_signed_as(i64::MAX, "devin", "ABCDE12345"));
        assert!(!process_signed_as(me, "devin\" or true", "ABCDE12345"));
    }
}
