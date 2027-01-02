// Following a link, and opening it somewhere it can do less harm.
//
// Tor sends a connection through three computers run by different volunteers.
// The first knows who you are but not where you are going; the last knows
// where but not who. That is what a stack of VPNs tries to do, without having
// to trust, or pay, a company at every step.
//
// Tor hides who you are. It does not make a bad site good: a fake login page
// still steals what you type into it.

use super::{Checked,check,is_private};
use crate::{paths,platform};
use crate::launch::windows_sandbox;
use std::io::{Read,Write};
use std::net::{Ipv4Addr,SocketAddrV4,TcpStream};
use std::path::{Path,PathBuf};
use std::process::Stdio;
use std::time::Duration;
use url::Url;

// where Tor Browser listens, and where Tor listens when installed by itself
const TOR_BROWSER_PORT:u16 = 9150;
const TOR_PORTS:&[u16] = &[TOR_BROWSER_PORT,9050];
const MAX_HOPS:usize = 10;
// a site can answer slowly forever; each step gets this many seconds
const STEP_SECONDS:&str = "30";

// The port of a running Tor. Another program could be using the same number,
// so ask: Tor answers a web request by saying that it is Tor.
pub fn tor_port() -> Option<u16> {
    TOR_PORTS.iter().copied().find(|port| is_tor(*port))
}

fn is_tor(port:u16) -> bool {
    let ask = || -> std::io::Result<String> {
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST,port);
        let mut stream = TcpStream::connect_timeout(&address.into(),Duration::from_millis(500))?;
        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
        stream.set_write_timeout(Some(Duration::from_secs(1)))?;
        stream.write_all(b"GET / HTTP/1.0\r\n\r\n")?;
        let mut answer = Vec::new();
        // read what came, even if the connection ends badly
        let _ = stream.take(4096).read_to_end(&mut answer);
        Ok(String::from_utf8_lossy(&answer).into_owned())
    };
    ask().is_ok_and(|answer| answer.contains("Tor is not an HTTP Proxy") || answer.contains("This is a SOCKS Proxy, Not An HTTP Proxy") || answer.contains("This is a SOCKs proxy, not an HTTP proxy"))
}

// ------------------------------------------------------ where does it end

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Route {
    Tor,
    // the site sees your address
    Direct,
}

#[derive(Debug,Clone)]
pub struct Trail {
    // every address on the way, the first one included
    pub steps:Vec<Url>,
    // the check of the last one
    pub end:Checked,
    // why it stopped early, if it did
    pub stopped:Option<String>,
}

// Ask each site where it sends visitors next, one step at a time. Pages are
// not loaded, so nothing in them can run. Every step is checked before it is
// contacted, so a link cannot bounce Petri into your home network.
pub fn follow(start:&Url,route:Route) -> Result<Trail,String> {
    let port = match route {
        // never quietly go direct when Tor was asked for
        Route::Tor => Some(tor_port().ok_or("Tor is not running. Open Tor Browser and wait until it is connected")?),
        Route::Direct => None,
    };
    follow_with(start,|url| next(url,port))
}

fn follow_with(start:&Url,next:impl Fn(&Url) -> Result<Option<Url>,String>) -> Result<Trail,String> {
    let mut steps = vec![start.clone()];
    let mut stopped = None;
    loop {
        let here = steps.last().expect("starts with one").clone();
        if !matches!(here.scheme(),"http" | "https") {
            stopped = Some("It tries to open something that is not a website.".into());
            break;
        }
        if is_private(&here) {
            stopped = Some("It points inside your own network, so Petri did not follow it.".into());
            break;
        }
        if steps.len() > MAX_HOPS {
            stopped = Some(format!("Petri gave up after {} steps.",MAX_HOPS));
            break;
        }
        match next(&here) {
            Ok(Some(url)) if steps.contains(&url) => {
                stopped = Some("It sends visitors round in a circle.".into());
                break;
            }
            Ok(Some(url)) => steps.push(url),
            Ok(None) => break,
            Err(error) if steps.len() == 1 => return Err(error),
            Err(error) => {
                stopped = Some(error);
                break;
            }
        }
    }
    let end = check(steps.last().expect("starts with one").as_str());
    Ok(Trail { steps, end, stopped })
}

fn next(url:&Url,tor:Option<u16>) -> Result<Option<Url>,String> {
    // HEAD asks for the answer without the page. a few sites refuse it
    let (status,address) = curl(url,tor,true)?;
    let (_,address) = if matches!(status,403 | 404 | 405 | 501) { curl(url,tor,false)? } else { (status,address) };
    if address.is_empty() {
        return Ok(None);
    }
    Url::parse(&address).map(Some).map_err(|_| "The site sends visitors to an address that makes no sense.".into())
}

// curl comes with Windows 10 and later, macOS, and nearly every Linux
fn curl(url:&Url,tor:Option<u16>,head:bool) -> Result<(u32,String),String> {
    let mut command = platform::command("curl");
    command
        // must be first: ignore the user's own curl settings
        .arg("--disable")
        .args(["--silent","--show-error","--globoff","--proto","=http,https","--max-redirs","0"])
        .args(["--connect-timeout",STEP_SECONDS,"--max-time",STEP_SECONDS,"--max-filesize","1000000"])
        // looks like any other browser, so sites answer as they would to one
        .args(["--user-agent","Mozilla/5.0"])
        .args(["--output",if cfg!(windows) { "NUL" } else { "/dev/null" }])
        .args(["--write-out","%{http_code} %{redirect_url}"]);
    if head {
        command.arg("--head");
    }
    if let Some(port) = tor {
        // the h in socks5h: Tor looks the name up too, or your internet
        // provider would still see which site it is. --noproxy with nothing
        // means no site is an exception, whatever NO_PROXY says
        command.args(["--proxy",&format!("socks5h://127.0.0.1:{}",port),"--noproxy",""]);
    }
    let output = command.args(["--url",url.as_str()]).stdin(Stdio::null()).output().map_err(|_| "curl was not found. Petri needs it to follow links".to_string())?;
    let answer = String::from_utf8_lossy(&output.stdout).trim_start().to_string();
    let (status,address) = answer.split_once(' ').unwrap_or((&answer,""));
    let status = status.trim().parse().unwrap_or(0);
    // 63: the page was bigger than we want, but the answer is already here
    if output.status.success() || (output.status.code() == Some(63) && status > 0) {
        return Ok((status,address.trim().to_string()));
    }
    Err(match output.status.code() {
        Some(6) => "No site with that name was found.".into(),
        Some(7) | Some(97) => "The site could not be reached.".into(),
        Some(28) => "The site took too long to answer.".into(),
        Some(35 | 51 | 60) => "The site could not prove who it is: its certificate is wrong. Do not open it.".into(),
        _ => format!("The site could not be asked: {}",String::from_utf8_lossy(&output.stderr).trim()),
    })
}

// ------------------------------------------------------------ opening it

pub fn in_default_browser(url:&Url) -> std::io::Result<()> {
    platform::open_url(url.as_str())
}

#[derive(Debug,Clone,PartialEq,Eq)]
pub enum TorOpened {
    Opened,
    // a running Tor Browser takes no links from other programs
    PasteIt,
}

pub fn in_tor_browser(url:&Url,chosen:Option<&Path>) -> Result<TorOpened,String> {
    if is_tor(TOR_BROWSER_PORT) {
        return Ok(TorOpened::PasteIt);
    }
    let program = tor_browser(chosen).ok_or("Tor Browser was not found")?;
    let mut command = platform::command(&program.to_string_lossy());
    if program.file_name().is_some_and(|name| name == "start-tor-browser") {
        command.arg("--detach");
    }
    command
        .arg(url.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("could not start Tor Browser: {}",e))?;
    Ok(TorOpened::Opened)
}

// Tor Browser is unpacked wherever the user likes. Look in the usual places,
// but not in Downloads: anything could have been put there.
pub fn tor_browser(chosen:Option<&Path>) -> Option<PathBuf> {
    if let Some(chosen) = chosen {
        return chosen.is_file().then(|| chosen.to_path_buf());
    }
    let var = |name:&str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    let mut places = Vec::new();
    if cfg!(windows) {
        let program = Path::new("Tor Browser").join("Browser").join("firefox.exe");
        let desktops = [var("USERPROFILE").map(|h| h.join("Desktop")),var("OneDrive").map(|h| h.join("Desktop"))];
        let others = [var("LOCALAPPDATA"),var("ProgramFiles"),var("ProgramFiles(x86)")];
        places.extend(desktops.into_iter().chain(others).flatten().map(|folder| folder.join(&program)));
    } else if cfg!(target_os = "macos") {
        places.push("/Applications/Tor Browser.app/Contents/MacOS/firefox".into());
    } else if let Some(home) = var("HOME") {
        let program = "tor-browser/Browser/start-tor-browser";
        places.extend([home.join(program),home.join("Desktop").join(program),home.join(".local/share").join(program)]);
        places.push(home.join(".local/share/torbrowser/tbb/x86_64").join(program));
        places.push(Path::new("/opt").join(program));
        places.push("/usr/bin/torbrowser-launcher".into());
    }
    places.into_iter().find(|path| path.is_file())
}

// Edge inside a throwaway Windows. Closing its window erases everything.
pub fn in_windows_sandbox(url:&Url) -> Result<(),String> {
    let settings = windows_sandbox::prepare_link(url,&paths::data_dir().join("windows-sandbox"))?;
    platform::open(&settings).map_err(|e| format!("could not start Windows Sandbox: {}",e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(text:&str) -> Url { Url::parse(text).unwrap() }

    #[test]
    fn follows_to_the_end_and_checks_it() {
        let trail = follow_with(&url("https://bit.ly/x"),|u| Ok((u.host_str() == Some("bit.ly")).then(|| url("https://paypa1.com/login")))).unwrap();
        assert_eq!(trail.steps.len(),2);
        assert!(trail.end.is_dangerous() && trail.stopped.is_none());
    }

    #[test]
    fn a_link_cannot_lead_into_the_home_network() {
        for inside in ["http://192.168.1.1/reboot","http://localhost/","http://[::1]/","http://0x7f.1/","file:///etc/passwd"] {
            let asked = std::cell::Cell::new(0);
            let trail = follow_with(&url("https://example.com/"),|_| {
                asked.set(asked.get() + 1);
                Ok(Some(url(inside)))
            }).unwrap();
            assert_eq!(asked.get(),1,"{} was contacted",inside);
            assert!(trail.stopped.is_some());
        }
    }

    #[test]
    fn does_not_follow_forever() {
        let circle = follow_with(&url("https://example.com/"),|_| Ok(Some(url("https://example.com/")))).unwrap();
        assert!(circle.stopped.unwrap().contains("circle"));
        let count = std::cell::Cell::new(0);
        let endless = follow_with(&url("https://example.com/"),|_| {
            count.set(count.get() + 1);
            Ok(Some(url(&format!("https://example.com/{}",count.get()))))
        }).unwrap();
        assert!(endless.stopped.is_some() && count.get() <= MAX_HOPS);
    }

    #[test]
    fn another_program_on_the_port_is_not_tor() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream,_) = listener.accept().unwrap();
            let _ = stream.read(&mut [0u8;64]);
            let _ = stream.write_all(b"HTTP/1.0 200 OK\r\n\r\nhello");
        });
        assert!(!is_tor(port));
        server.join().unwrap();
        assert!(!is_tor(port),"nothing is listening now");
    }

    // A stand-in for Tor that writes down what it was asked for. If the name
    // were looked up on this computer instead, an address would arrive here,
    // or nothing at all.
    #[test]
    fn tor_is_given_the_name_not_an_address() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream,_) = listener.accept().unwrap();
            let mut hello = [0u8;2];
            stream.read_exact(&mut hello).unwrap();
            stream.read_exact(&mut vec![0u8;hello[1] as usize]).unwrap();
            stream.write_all(&[5,0]).unwrap();
            // version, connect, reserved, 3 = "a name follows", its length
            let mut request = [0u8;5];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(request[3],3);
            let mut name = vec![0u8;request[4] as usize + 2];
            stream.read_exact(&mut name).unwrap();
            stream.write_all(&[5,0,0,1,0,0,0,0,0,0]).unwrap();
            let _ = stream.read(&mut [0u8;2048]);
            stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: https://example.org/next\r\nContent-Length: 0\r\n\r\n").unwrap();
            String::from_utf8(name[..name.len() - 2].to_vec()).unwrap()
        });
        let answer = next(&url("http://secret-site.example/"),Some(port)).unwrap();
        assert_eq!(answer.unwrap().as_str(),"https://example.org/next");
        assert_eq!(server.join().unwrap(),"secret-site.example");
    }
}
