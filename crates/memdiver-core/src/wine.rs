//! Wine/Proton process discovery on Linux hosts.
//!
//! Runeforge and Grimoire run Windows game clients under Wine or Proton.
//! Those clients are Linux processes whose `/proc/<pid>/{comm,exe,cmdline,maps}`
//! tell this module apart from ordinary processes: a Wine/Proton-looking
//! process is a candidate only when its mappings contain an executable whose
//! file name matches one of the caller-supplied image names. A command line
//! that merely mentions the game is never enough, and the 15-character
//! `/proc/<pid>/comm` limit never decides a match on its own (the executable
//! link and the mappings carry the full names).
//!
//! Discovery extends process pinning instead of replacing it (AGENTS
//! invariant 26): [`discover_wine_processes`](crate::discover_wine_processes) captures each candidate's
//! identity (the start time from `/proc/<pid>/stat`) while enumerating, and
//! [`WineImage::open_verified`] opens the process and refuses it unless the
//! opened handle still has that identity and still runs the named image.
//! A candidate whose identity cannot be read is not a match.
//!
//! Game-specific names are always a parameter; nothing here knows about
//! World of Warcraft.

use crate::profile::profile_scope;
use std::path::{Path, PathBuf};

use crate::address::Address;
use crate::error::{Error, Result};
use crate::process::Process;

/// Maximum size of `/proc/<pid>/maps` inspected during discovery.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const MAX_MAPS_BYTES: u64 = 8 * 1024 * 1024;

/// The parts of `/proc/<pid>` that classification needs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessView {
    /// `/proc/<pid>/comm` contents (the kernel truncates it to 15 characters).
    pub comm: Option<String>,
    /// The `/proc/<pid>/exe` link target.
    pub exe: Option<String>,
    /// The `/proc/<pid>/cmdline` arguments.
    pub cmdline: Vec<String>,
}

/// A Windows image found in a Wine/Proton process (or a process named like
/// the image).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WineImage {
    /// The process identifier.
    pub pid: u32,
    /// The matched image name, as spelled in the image's file name.
    pub name: String,
    /// The image's path: the `/proc/<pid>/maps` path for Wine processes, the
    /// executable link target for exact name matches.
    pub path: Option<PathBuf>,
    /// The image base (the lowest mapping of the file, when at least one of
    /// its mappings is executable), when mappings were inspected.
    pub base: Option<Address>,
    /// The process identity captured during enumeration (the start time from
    /// `/proc/<pid>/stat`). [`discover_wine_processes`](crate::discover_wine_processes) always fills it;
    /// [`WineImage::open_verified`] compares it against the opened handle.
    pub start_time: Option<u64>,
}

impl WineImage {
    /// Opens the candidate process and verifies it is still the enumerated
    /// process running the named image.
    ///
    /// The handle's start time is compared with [`WineImage::start_time`] and
    /// the image name is verified against the opened handle (the process's
    /// own name or one of its mapped modules). Verification fails closed: an
    /// image without a captured identity (a hand-built [`WineImage`]) is
    /// refused, never verified by name alone. A process that exited, was
    /// replaced or no longer runs the image is refused with
    /// [`Error::ProcessChanged`]; callers re-discover and retry.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ProcessChanged`] when the identity is missing or does
    /// not verify, or the image name does not verify, and the same open
    /// errors as [`Process::open`] otherwise.
    pub fn open_verified(&self) -> Result<Process> {
        let Some(expected) = self.start_time else {
            return Err(Error::ProcessChanged {
                name: self.name.clone(),
            });
        };
        let process = Process::open(self.pid)?;
        if process.start_time() != expected {
            return Err(Error::ProcessChanged {
                name: self.name.clone(),
            });
        }
        let name_matches = match process.name() {
            Ok(Some(name)) => matches_image(&name, std::slice::from_ref(&self.name)),
            _ => false,
        };
        let image_present = name_matches || matches!(process.module(&self.name), Ok(Some(_)));
        if !image_present {
            return Err(Error::ProcessChanged {
                name: self.name.clone(),
            });
        }
        Ok(process)
    }
}

/// Returns the file name component of a Unix or Windows path.
#[must_use]
pub fn base_name(value: &str) -> &str {
    value.rsplit(['/', '\\']).next().unwrap_or(value)
}

/// Returns `true` when `candidate` names one of `names`, ignoring case.
#[must_use]
pub fn matches_image(candidate: &str, names: &[String]) -> bool {
    let base = base_name(candidate);
    names.iter().any(|name| base.eq_ignore_ascii_case(name))
}

/// Returns `true` when a process looks like a Wine, Proton or Steam helper.
#[must_use]
pub fn looks_like_wine(comm: Option<&str>, exe: Option<&str>, cmdline: &[String]) -> bool {
    let haystack = format!(
        "{} {} {}",
        comm.unwrap_or_default(),
        exe.unwrap_or_default(),
        cmdline.join(" ")
    )
    .to_ascii_lowercase();
    ["wine", "proton", "steam", "pressure-vessel"]
        .iter()
        .any(|needle| haystack.contains(needle))
}

/// Finds the image base and path of a mapped executable in `/proc/<pid>/maps`
/// bytes.
///
/// Every mapping of the file is considered so the read-only PE header mapping
/// wins over the executable `.text` mapping. The file must have at least one
/// executable mapping. Paths are preserved as raw bytes (they can be
/// non-UTF-8) through [`memdiver_sys::parse_maps_region`].
#[must_use]
pub fn mapped_image(maps: &[u8], names: &[String]) -> Option<(u64, PathBuf)> {
    let mut lowest: Option<u64> = None;
    let mut path: Option<PathBuf> = None;
    let mut executable = false;
    for line in maps.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        let Some(region) = memdiver_sys::parse_maps_region(line) else {
            continue;
        };
        let Some(mapped_path) = region.path.as_deref() else {
            continue;
        };
        if !matches_image_path(mapped_path, names) {
            continue;
        }
        lowest = Some(lowest.map_or(region.base, |current| current.min(region.base)));
        executable |= region.protection.is_executable();
        path = Some(mapped_path.to_path_buf());
    }
    if executable {
        Some((lowest?, path?))
    } else {
        None
    }
}

/// Returns `true` when the path's file name matches one of `names`.
fn matches_image_path(path: &Path, names: &[String]) -> bool {
    path.file_name()
        .is_some_and(|file| matches_image(&file.to_string_lossy(), names))
}

/// Classifies one process without touching `/proc`.
///
/// Exact image names win (`comm` first, then the executable link). A
/// Wine/Proton-looking process is accepted only when its mappings contain an
/// executable matching one of `names`; a command line that merely mentions
/// the game is not enough. The returned [`WineImage`] has no `start_time`:
/// callers that read `/proc` attach the identity they captured (see
/// [`WineImage::open_verified`]).
#[must_use]
pub fn classify(
    view: &ProcessView,
    maps: Option<&[u8]>,
    pid: u32,
    names: &[String],
) -> Option<WineImage> {
    if let Some(label) = view
        .comm
        .as_deref()
        .filter(|candidate| matches_image(candidate, names))
    {
        return Some(WineImage {
            pid,
            name: base_name(label).to_owned(),
            path: None,
            base: None,
            start_time: None,
        });
    }
    if let Some(label) = view
        .exe
        .as_deref()
        .filter(|candidate| matches_image(candidate, names))
    {
        return Some(WineImage {
            pid,
            name: base_name(label).to_owned(),
            path: Some(PathBuf::from(label)),
            base: None,
            start_time: None,
        });
    }
    if looks_like_wine(view.comm.as_deref(), view.exe.as_deref(), &view.cmdline)
        && let Some((base, path)) = maps.and_then(|maps| mapped_image(maps, names))
    {
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| base_name(&path.to_string_lossy()).to_owned());
        return Some(WineImage {
            pid,
            name,
            path: Some(path),
            base: Some(Address::new(base)),
            start_time: None,
        });
    }
    None
}

/// Lists Wine/Proton processes whose mappings run one of `names`, plus
/// processes named exactly like one of `names`.
///
/// Every result carries the identity captured during enumeration; open it
/// with [`WineImage::open_verified`] so the pinned handle is verified against
/// that identity and image name (AGENTS invariant 26). Only Linux hosts can
/// see Wine/Proton processes in `/proc`.
///
/// # Errors
///
/// Returns [`Error::Unsupported`] on platforms without `/proc`, and the
/// classified I/O error when `/proc` cannot be read.
pub fn discover(names: &[String]) -> Result<Vec<WineImage>> {
    profile_scope!("wine::discover");
    #[cfg(target_os = "linux")]
    {
        linux::discover(names)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = names;
        Err(crate::error::Error::Unsupported {
            operation: "Wine/Proton process discovery",
            reason: "discovery reads /proc and is available on Linux hosts only",
        })
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs;
    use std::io::Read;

    use super::{MAX_MAPS_BYTES, ProcessView, WineImage, classify, looks_like_wine};
    use crate::error::{Error, Result};

    pub(super) fn discover(names: &[String]) -> Result<Vec<WineImage>> {
        let entries = fs::read_dir("/proc").map_err(|source| Error::Enumerate {
            pid: std::process::id(),
            what: "Wine/Proton processes",
            source: memdiver_sys::Error::from(source),
        })?;
        let own = std::process::id();
        let mut images = Vec::new();
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|value| value.parse::<u32>().ok())
            else {
                continue;
            };
            if pid == own {
                continue;
            }
            if let Some(image) = inspect(pid, names) {
                images.push(image);
            }
        }
        images.sort_by_key(|image| image.pid);
        images.dedup_by_key(|image| image.pid);
        Ok(images)
    }

    fn inspect(pid: u32, names: &[String]) -> Option<WineImage> {
        // A candidate whose identity cannot be read is not a match (AGENTS
        // invariant 26).
        let start_time = read_start_time(pid)?;
        let view = ProcessView {
            comm: read_trimmed(&format!("/proc/{pid}/comm")),
            cmdline: read_cmdline(pid),
            exe: fs::read_link(format!("/proc/{pid}/exe"))
                .ok()
                .map(|path| path.to_string_lossy().into_owned()),
        };
        if let Some(mut image) = classify(&view, None, pid, names) {
            image.start_time = Some(start_time);
            return Some(image);
        }
        if !looks_like_wine(view.comm.as_deref(), view.exe.as_deref(), &view.cmdline) {
            return None;
        }
        let maps = read_maps(pid);
        let mut image = classify(&view, maps.as_deref(), pid, names)?;
        image.start_time = Some(start_time);
        Some(image)
    }

    /// The start time from `/proc/<pid>/stat` (field 22), parsed by the sys
    /// layer's stat parser.
    fn read_start_time(pid: u32) -> Option<u64> {
        let data = fs::read(format!("/proc/{pid}/stat")).ok()?;
        memdiver_sys::parse_start_time(&data)
    }

    fn read_trimmed(path: &str) -> Option<String> {
        let value = fs::read_to_string(path).ok()?;
        let value = value.trim().to_owned();
        (!value.is_empty()).then_some(value)
    }

    fn read_cmdline(pid: u32) -> Vec<String> {
        let Ok(bytes) = fs::read(format!("/proc/{pid}/cmdline")) else {
            return Vec::new();
        };
        bytes
            .split(|byte| *byte == 0)
            .filter(|part| !part.is_empty())
            .map(|part| String::from_utf8_lossy(part).into_owned())
            .collect()
    }

    fn read_maps(pid: u32) -> Option<Vec<u8>> {
        let file = fs::File::open(format!("/proc/{pid}/maps")).ok()?;
        let mut buffer = Vec::new();
        file.take(MAX_MAPS_BYTES).read_to_end(&mut buffer).ok()?;
        Some(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(comm: Option<&str>, exe: Option<&str>, args: &[&str]) -> ProcessView {
        ProcessView {
            comm: comm.map(str::to_owned),
            cmdline: args.iter().map(|arg| (*arg).to_owned()).collect(),
            exe: exe.map(str::to_owned),
        }
    }

    #[test]
    fn classifies_an_exact_image_name() {
        let names = vec!["wow.exe".to_owned()];
        let image = classify(&view(Some("wow.exe"), None, &[]), None, 12, &names).expect("comm");
        assert_eq!(image.name, "wow.exe");
        assert_eq!(image.pid, 12);
        assert!(image.path.is_none());
        assert!(image.base.is_none());

        let image = classify(
            &view(None, Some(r"C:\Games\Wow.exe"), &[]),
            None,
            13,
            &names,
        )
        .expect("exe");
        assert_eq!(image.name, "Wow.exe");
        assert_eq!(
            image.path.as_deref(),
            Some(std::path::Path::new(r"C:\Games\Wow.exe"))
        );
    }

    #[test]
    fn rejects_a_launcher_that_only_mentions_the_game() {
        let names = vec!["wow.exe".to_owned()];
        let launcher = view(Some("wine"), Some("/usr/bin/wine"), &["wine", "wow.exe"]);
        let maps = b"\
00400000-00401000 r-xp 00000000 08:01 1 /usr/bin/wine
";
        assert_eq!(classify(&launcher, Some(maps), 1, &names), None);
    }

    #[test]
    fn accepts_a_wine_process_that_maps_the_game() {
        let names = vec!["wow.exe".to_owned()];
        let wine = view(
            Some("wine64-preloader"),
            Some("/usr/bin/wine64-preloader"),
            &["wine64-preloader"],
        );
        let maps = b"\
00400000-00401000 r--p 00000000 08:01 42 /games/wow.exe
00401000-009e7000 r-xp 00001000 08:01 42 /games/wow.exe
";
        let image = classify(&wine, Some(maps), 99, &names).expect("wine mapping");
        assert_eq!(image.name, "wow.exe");
        assert_eq!(image.pid, 99);
        assert_eq!(
            image.path.as_deref(),
            Some(std::path::Path::new("/games/wow.exe"))
        );
        assert_eq!(image.base, Some(Address::new(0x0040_0000)));
    }

    #[test]
    fn a_command_line_alone_never_matches() {
        let names = vec!["wow.exe".to_owned()];
        let shell = view(Some("bash"), Some("/bin/bash"), &["bash", "wow.exe"]);
        assert_eq!(classify(&shell, None, 1, &names), None);
    }

    #[test]
    fn matches_only_the_file_name() {
        let names = vec!["wow.exe".to_owned()];
        assert!(matches_image("wow.exe", &names));
        assert!(matches_image("Wow.Exe", &names));
        assert!(matches_image(r"Z:\Games\World of Warcraft\Wow.exe", &names));
        assert!(!matches_image("wow.exe.bak", &names));
        assert!(!matches_image("wow", &names));
    }

    #[test]
    fn extracts_unix_and_windows_base_names() {
        assert_eq!(base_name("/usr/bin/wine"), "wine");
        assert_eq!(base_name(r"C:\Games\wow.exe"), "wow.exe");
        assert_eq!(base_name("wow.exe"), "wow.exe");
    }

    #[test]
    fn finds_the_image_base_below_the_text_mapping() {
        let names = vec!["wow.exe".to_owned()];
        let maps = b"\
00400000-00401000 r--p 00000000 08:01 42 /games/wow.exe
00401000-009e7000 r-xp 00001000 08:01 42 /games/wow.exe
7f0000000000-7f0000001000 r-xp 00000000 08:01 43 /usr/lib/wine/wine
";
        assert_eq!(
            mapped_image(maps, &names),
            Some((0x0040_0000, PathBuf::from("/games/wow.exe")))
        );
    }

    #[test]
    fn ignores_non_executable_and_unrelated_mappings() {
        let names = vec!["wow.exe".to_owned()];
        let maps = b"\
00400000-00401000 r--p 00000000 08:01 42 /games/wow.exe
10000000-10001000 rw-p 00000000 08:01 42 /games/wow.exe
20000000-20001000 r-xp 00000000 08:01 44 /games/other.exe
";
        assert_eq!(mapped_image(maps, &names), None);
    }

    #[test]
    fn recognises_wine_and_proton_processes() {
        assert!(looks_like_wine(Some("wine64-preloader"), None, &[]));
        assert!(looks_like_wine(None, None, &["proton".to_owned()]));
        assert!(!looks_like_wine(Some("bash"), Some("/bin/bash"), &[]));
    }

    #[test]
    fn tolerates_the_fifteen_character_comm_limit() {
        let names = vec!["a_very_long_image_name.exe".to_owned()];
        // The kernel truncates `comm` to 15 characters: neither a truncated
        // game name nor a truncated wine name matches by `comm` alone.
        let truncated = view(
            Some("a_very_long_imag"),
            Some("/games/a_very_long_image_name.exe"),
            &[],
        );
        let image = classify(&truncated, None, 5, &names).expect("exe link decides");
        assert_eq!(image.name, "a_very_long_image_name.exe");

        let wine = view(
            Some("wine64-preloade"),
            Some("/usr/bin/wine64-preloader"),
            &[],
        );
        let maps = b"\
00400000-00401000 r-xp 00000000 08:01 42 /games/a_very_long_image_name.exe
";
        let image = classify(&wine, Some(maps), 6, &names).expect("maps decide");
        assert_eq!(image.name, "a_very_long_image_name.exe");
        assert_eq!(image.base, Some(Address::new(0x0040_0000)));
    }

    #[test]
    fn maps_parsing_skips_the_padded_inode_column() {
        let names = vec!["demo.exe".to_owned()];
        let maps = b"\
00400000-00401000 r-xp 00000000 08:01  12345678    /games/demo.exe
";
        assert_eq!(
            mapped_image(maps, &names),
            Some((0x0040_0000, PathBuf::from("/games/demo.exe")))
        );
    }

    #[cfg(not(unix))]
    #[test]
    fn maps_parsing_decodes_paths_lossily_off_unix() {
        let names = vec!["demo.exe".to_owned()];
        let mut maps = b"00400000-00401000 r-xp 00000000 08:01 42 /games/\xff/".to_vec();
        maps.extend_from_slice(b"demo.exe\n");
        let (base, path) = mapped_image(&maps, &names).expect("mapping");
        assert_eq!(base, 0x0040_0000);
        assert_eq!(path, PathBuf::from("/games/\u{FFFD}/demo.exe"));
    }

    #[cfg(unix)]
    #[test]
    fn maps_parsing_preserves_non_utf8_paths() {
        use std::os::unix::ffi::OsStringExt;
        let names = vec!["demo.exe".to_owned()];
        let mut maps = b"00400000-00401000 r-xp 00000000 08:01 42 /games/\xff/".to_vec();
        maps.extend_from_slice(b"demo.exe\n");
        let (base, path) = mapped_image(&maps, &names).expect("non-UTF-8 mapping");
        assert_eq!(base, 0x0040_0000);
        let expected = PathBuf::from(std::ffi::OsString::from_vec(
            b"/games/\xff/demo.exe".to_vec(),
        ));
        assert_eq!(path, expected);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn discovers_a_process_named_like_the_game() {
        use std::process::Command;
        use std::thread;
        use std::time::{Duration, Instant};

        let directory =
            std::env::temp_dir().join(format!("memdiver-wine-discovery-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("tempdir");
        let exe = directory.join("wow.exe");
        std::fs::copy("/bin/sleep", &exe).expect("copy sleep");
        thread::sleep(Duration::from_millis(50));
        let mut spawned = None;
        for _ in 0..20 {
            match Command::new(&exe).arg("30").spawn() {
                Ok(child) => {
                    spawned = Some(child);
                    break;
                }
                Err(_) => thread::sleep(Duration::from_millis(25)),
            }
        }
        let mut child = spawned.expect("spawn fake wow.exe");
        let names = vec!["wow.exe".to_owned()];

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut found = None;
        while Instant::now() < deadline {
            if let Ok(images) = discover(&names) {
                found = images.into_iter().find(|image| image.pid == child.id());
            }
            if found.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let image = found.expect("the fake wow.exe process was not discovered");
        assert_eq!(image.name, "wow.exe");
        // Identity was captured during enumeration and verifies against the
        // opened handle while the child is still alive.
        let _process = image.open_verified().expect("verified open");
        drop(_process);
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&directory);
    }
}
