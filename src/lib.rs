pub mod capture;
pub mod classifier;
pub mod decoder;
pub mod diff;
pub mod har;
pub mod opt_out;
pub mod policy;
pub mod sarif;
pub mod site;
pub mod types;
pub mod ui;

use std::path::{Path, PathBuf};

/// Formats a snapshot version label consistently across CLI, GUI, static site, and reports:
/// `"local"` -> `"(local)"`, `"v1.0"` -> `"v1.0"`, `"1.0.0"` -> `"v1.0.0"`.
pub fn version_label(version: &str) -> String {
    if version.is_empty() {
        String::new()
    } else if version.eq_ignore_ascii_case("local") {
        "(local)".to_string()
    } else if version.starts_with('v') || version.starts_with('V') {
        version.to_string()
    } else {
        format!("v{version}")
    }
}

/// Returns true if `dir` looks like an existing Glassbox workspace/repository root.
pub fn is_workspace_dir(dir: &Path) -> bool {
    dir.join("profiles").is_dir()
        || dir.join("data").join("captures").is_dir()
        || dir.join("data").join("reports").is_dir()
        || dir.join("data").join("diffs").is_dir()
}

/// Platform-standard per-user data directory for standalone Glassbox installs.
pub fn default_user_data_dir() -> Option<PathBuf> {
    default_user_data_dir_with(
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from),
        std::env::var_os("USERPROFILE").map(PathBuf::from),
        std::env::var_os("XDG_DATA_HOME").map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
    )
}

fn non_empty_path(p: Option<PathBuf>) -> Option<PathBuf> {
    p.filter(|path| !path.as_os_str().is_empty())
}

#[doc(hidden)]
pub fn default_user_data_dir_with(
    local_app_data: Option<PathBuf>,
    user_profile: Option<PathBuf>,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let _ = (xdg_data_home, home);
        if let Some(local) = non_empty_path(local_app_data) {
            return Some(local.join("Glassbox"));
        }
        non_empty_path(user_profile).map(|u| u.join(".glassbox"))
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (local_app_data, user_profile, xdg_data_home);
        non_empty_path(home).map(|h| {
            h.join("Library")
                .join("Application Support")
                .join("Glassbox")
        })
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        let _ = (local_app_data, user_profile);
        if let Some(xdg) = non_empty_path(xdg_data_home) {
            return Some(xdg.join("glassbox"));
        }
        non_empty_path(home).map(|h| h.join(".local").join("share").join("glassbox"))
    }
}

/// Resolves the Glassbox workspace root (`data/`, `site/`, `profiles/`) in priority order:
/// 1. Explicit `--data-dir` path
/// 2. `GLASSBOX_HOME` environment variable
/// 3. Current working directory if it already contains a Glassbox workspace
/// 4. Up to 5 parent directories of the current executable (when `check_exe_ancestors` is true)
/// 5. Platform per-user data directory (`%LOCALAPPDATA%\Glassbox`, `~/Library/Application Support/Glassbox`, `~/.local/share/glassbox`)
/// 6. Current working directory fallback
pub fn resolve_workspace_root(explicit: Option<&Path>, check_exe_ancestors: bool) -> PathBuf {
    let env_home = std::env::var_os("GLASSBOX_HOME").map(PathBuf::from);
    let cwd = std::env::current_dir().ok();
    let exe = if check_exe_ancestors {
        std::env::current_exe().ok()
    } else {
        None
    };
    resolve_workspace_root_with(
        explicit,
        env_home.as_deref(),
        cwd.as_deref(),
        exe.as_deref(),
        default_user_data_dir(),
    )
}

#[doc(hidden)]
pub fn resolve_workspace_root_with(
    explicit: Option<&Path>,
    env_home: Option<&Path>,
    cwd: Option<&Path>,
    exe: Option<&Path>,
    user_data_dir: Option<PathBuf>,
) -> PathBuf {
    if let Some(dir) = explicit.filter(|p| !p.as_os_str().is_empty()) {
        return dir.to_path_buf();
    }
    if let Some(dir) = env_home.filter(|p| !p.as_os_str().is_empty()) {
        return dir.to_path_buf();
    }
    if let Some(dir) = cwd {
        if is_workspace_dir(dir) {
            return dir.to_path_buf();
        }
    }
    if let Some(exe_path) = exe {
        for ancestor in exe_path.ancestors().skip(1).take(5) {
            if is_workspace_dir(ancestor) {
                return ancestor.to_path_buf();
            }
        }
    }
    if let Some(dir) = user_data_dir {
        return dir;
    }
    cwd.map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}
