// Is there a newer Petri, and getting it with `git pull`.
//
// This only works for a copy built from its own source folder. An installed
// Petri has no git folder to pull into, so it says so instead.
//
// An update is code that will run on this computer, so:
//   - it may only come from the official repository, over a protected connection
//   - `--ff-only` means git adds the new commits on top or does nothing. It
//     never merges, and it refuses rather than overwrite a file you changed.

use crate::platform;
use std::path::{Path,PathBuf};
use std::process::Stdio;

pub const RELEASES:&str = "https://github.com/PyMite6941/petri/releases";
// what is left to do after a pull: git only fetches the source code
pub const BUILD_COMMAND:&str = "cargo run --release";
const OFFICIAL:&str = "pymite6941/petri";
// plenty to read in a small panel
const MAX_SHOWN:usize = 5;

#[derive(Debug,Clone,PartialEq,Eq)]
pub enum Status {
    Current,
    Available(Available),
    // cannot be updated with git pull, and why, for the user to read
    Unavailable(String),
}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Available {
    pub commits:usize,
    // the first line of the newest few commits
    pub changes:Vec<String>,
}

// The source folder this program was built in. Found from where the program
// is, never from the current folder, which could be a download.
pub fn source_folder() -> Option<PathBuf> {
    folder_of(&std::env::current_exe().ok()?)
}

fn folder_of(exe:&Path) -> Option<PathBuf> {
    // builds land in <source>/dist/release or <source>/dist/<target>/release
    let dist = exe.ancestors().find(|folder| folder.file_name().is_some_and(|name| name == "dist"))?;
    let source = dist.parent()?;
    (source.join(".git").exists() && source.join("Cargo.toml").is_file()).then(|| source.to_path_buf())
}

pub fn check() -> Status {
    match source_folder() {
        Some(folder) => check_in(&folder,is_official).unwrap_or_else(Status::Unavailable),
        None => Status::Unavailable("This copy of Petri was not built from its source folder, so git pull cannot update it. Get new versions from the Releases page.".into()),
    }
}

pub fn install() -> Result<(),String> {
    let folder = source_folder().ok_or("Petri's source folder is gone")?;
    install_in(&folder,is_official)
}

fn check_in(folder:&Path,trusted:fn(&str) -> bool) -> Result<Status,String> {
    let remote = trusted_remote(folder,trusted)?;
    git(folder,&["fetch","--quiet",&remote])?;

    // "<only here> <only on GitHub>"
    let counts = git(folder,&["rev-list","--left-right","--count","HEAD...@{upstream}"])?;
    let mut counts = counts.split_whitespace().map(|n| n.parse::<usize>());
    let (Some(Ok(ahead)),Some(Ok(behind))) = (counts.next(),counts.next()) else {
        return Err("git gave an answer Petri does not understand".into());
    };
    if behind == 0 {
        return Ok(Status::Current);
    }
    if ahead > 0 {
        return Err(format!("There are {} new commits on GitHub, but this copy also has {} of its own. Combine them yourself with git.",behind,ahead));
    }
    let shown = format!("--max-count={}",MAX_SHOWN);
    let changes = git(folder,&["log","--format=%s",&shown,"HEAD..@{upstream}"])?;
    Ok(Status::Available(Available { commits: behind, changes: changes.lines().map(str::to_string).collect() }))
}

fn install_in(folder:&Path,trusted:fn(&str) -> bool) -> Result<(),String> {
    // asked again: the settings may have changed since the check
    trusted_remote(folder,trusted)?;
    git(folder,&["pull","--ff-only","--no-rebase","--quiet"]).map(|_| ())
}

// the name of the remote this branch pulls from, if it is one to trust
fn trusted_remote(folder:&Path,trusted:fn(&str) -> bool) -> Result<String,String> {
    let branch = git(folder,&["symbolic-ref","--short","HEAD"]).map_err(|_| "This copy is not on a branch, so there is nothing to pull.".to_string())?;
    let remote = git(folder,&["config","--get",&format!("branch.{}.remote",branch)])
        .map_err(|_| format!("The branch '{}' does not follow a branch on GitHub. Updates arrive on 'master'.",branch))?;
    // the address after git's own rewriting rules, so the one really used
    let address = git(folder,&["remote","get-url",&remote])?;
    if !trusted(&address) {
        return Err(format!("This copy gets its code from {}, which is not the official Petri repository, so Petri will not update from it.",without_login(&address)));
    }
    Ok(remote)
}

// a login can be stored inside an address; never show it
fn without_login(address:&str) -> String {
    match address.split_once("://") {
        Some((scheme,rest)) => {
            let (host,path) = rest.split_once('/').unwrap_or((rest,""));
            format!("{}://{}/{}",scheme,host.rsplit('@').next().unwrap_or(host),path)
        }
        None => address.to_string(),
    }
}

fn is_official(address:&str) -> bool {
    let address = without_login(address).to_lowercase();
    // https and ssh only: http and git:// can be changed on the way
    let path = ["https://github.com/","ssh://github.com/","git@github.com:"].iter().find_map(|start| address.strip_prefix(start));
    let Some(path) = path else { return false };
    let path = path.trim_end_matches('/');
    path.strip_suffix(".git").unwrap_or(path) == OFFICIAL
}

fn git(folder:&Path,args:&[&str]) -> Result<String,String> {
    let output = platform::command("git")
        // give up on a connection that has stopped moving
        .args(["-c","http.lowSpeedLimit=1000","-c","http.lowSpeedTime=30"])
        .args(args)
        .current_dir(folder)
        // there is no terminal to answer a password question in: fail instead
        .env("GIT_TERMINAL_PROMPT","0")
        .env("GCM_INTERACTIVE","never")
        .env("SSH_ASKPASS_REQUIRE","never")
        // these would point git at a different folder
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .stdin(Stdio::null())
        .output()
        .map_err(|_| "git was not found. Install it from https://git-scm.com/downloads".to_string())?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).trim().to_string());
    }
    let error = String::from_utf8_lossy(&output.stderr).trim().to_string();
    Err(if error.is_empty() { format!("git {} failed",args[0]) } else { error })
}

#[cfg(test)]
mod tests {
    use super::*;

    // two folders in a new temporary one: "github", and a "copy" cloned from it
    struct Repos(PathBuf);

    impl Repos {
        fn new(name:&str) -> Self {
            let root = std::env::temp_dir().join(format!("petri-update-{}-{}",name,std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(root.join("github")).unwrap();
            let repos = Self(root);
            git(&repos.github(),&["init","--quiet","--initial-branch=master"]).unwrap();
            commit(&repos.github(),"file.txt","one","first");
            git(&repos.0,&["clone","--quiet","github","copy"]).unwrap();
            repos
        }
        fn github(&self) -> PathBuf { self.0.join("github") }
        fn copy(&self) -> PathBuf { self.0.join("copy") }
        fn file(&self) -> String { std::fs::read_to_string(self.copy().join("file.txt")).unwrap() }
    }

    impl Drop for Repos {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }

    fn commit(folder:&Path,file:&str,text:&str,message:&str) {
        std::fs::write(folder.join(file),text).unwrap();
        git(folder,&["add","."]).unwrap();
        git(folder,&["-c","user.name=test","-c","user.email=test@example.com","-c","commit.gpgsign=false","commit","--quiet","-m",message]).unwrap();
    }

    fn anywhere(_:&str) -> bool { true }

    #[test]
    fn finds_and_installs_an_update() {
        let repos = Repos::new("install");
        assert_eq!(check_in(&repos.copy(),anywhere),Ok(Status::Current));

        commit(&repos.github(),"file.txt","two","second");
        commit(&repos.github(),"file.txt","three","third");
        let expected = Available { commits: 2, changes: vec!["third".into(),"second".into()] };
        assert_eq!(check_in(&repos.copy(),anywhere),Ok(Status::Available(expected)));
        assert_eq!(repos.file(),"one","checking must not change any file");

        install_in(&repos.copy(),anywhere).unwrap();
        assert_eq!(repos.file(),"three");
        assert_eq!(check_in(&repos.copy(),anywhere),Ok(Status::Current));
    }

    #[test]
    fn never_overwrites_your_own_changes() {
        let repos = Repos::new("dirty");
        commit(&repos.github(),"file.txt","two","second");
        std::fs::write(repos.copy().join("file.txt"),"mine").unwrap();
        assert!(install_in(&repos.copy(),anywhere).is_err());
        assert_eq!(repos.file(),"mine");
    }

    #[test]
    fn does_not_offer_what_a_pull_cannot_do() {
        let repos = Repos::new("diverged");
        commit(&repos.github(),"file.txt","two","second");
        commit(&repos.copy(),"mine.txt","mine","my own commit");
        assert!(check_in(&repos.copy(),anywhere).unwrap_err().contains("of its own"));
        assert!(install_in(&repos.copy(),anywhere).is_err());

        git(&repos.copy(),&["checkout","--quiet","-b","mine"]).unwrap();
        assert!(check_in(&repos.copy(),anywhere).unwrap_err().contains("does not follow"));
    }

    #[test]
    fn refuses_other_repositories() {
        let repos = Repos::new("untrusted");
        commit(&repos.github(),"file.txt","two","second");
        assert!(check_in(&repos.copy(),is_official).unwrap_err().contains("not the official"));
        assert!(install_in(&repos.copy(),is_official).is_err());
        assert_eq!(repos.file(),"one");
    }

    #[test]
    fn knows_the_official_address() {
        for good in [
            "https://github.com/PyMite6941/petri",
            "https://github.com/PyMite6941/petri.git",
            "https://someone:token@github.com/PyMite6941/petri/",
            "git@github.com:PyMite6941/petri.git",
            "ssh://git@github.com/PyMite6941/petri.git",
        ] {
            assert!(is_official(good),"{}",good);
        }
        for bad in [
            "http://github.com/PyMite6941/petri",
            "git://github.com/PyMite6941/petri",
            "https://github.com/someone/petri",
            "https://github.com/PyMite6941/petri-extra",
            "https://github.com.example.com/PyMite6941/petri",
            "https://github.com@example.com/PyMite6941/petri",
            "https://example.com/https://github.com/PyMite6941/petri",
            "ext::sh -c evil",
            "/tmp/petri",
        ] {
            assert!(!is_official(bad),"{}",bad);
        }
        assert_eq!(without_login("https://me:secret@example.com/a"),"https://example.com/a");
    }

    #[test]
    fn only_a_build_in_its_source_folder_can_update() {
        let repos = Repos::new("folder");
        let copy = repos.copy();
        assert_eq!(folder_of(&copy.join("dist/release/petri")),None,"no Cargo.toml");
        std::fs::write(copy.join("Cargo.toml"),"").unwrap();
        assert_eq!(folder_of(&copy.join("dist/release/petri")),Some(copy.clone()));
        assert_eq!(folder_of(&copy.join("dist/x86_64-pc-windows-msvc/release/petri.exe")),Some(copy.clone()));
        assert_eq!(folder_of(&copy.join("petri")),None);
    }
}
