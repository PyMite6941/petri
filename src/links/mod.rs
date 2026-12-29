// Where does this link really go?
//
// `check` only reads the link; nothing is contacted. It looks for the tricks
// that make a link seem to belong to somebody else, and for links that start
// something other than a web page. QR codes go through the same check, since
// most of them hold a link.
//
// The link is read by the `url` crate, which follows the same rules as
// browsers. That matters: a home-made reader that disagrees with the browser
// about where the site name ends is itself a way to be fooled.
//
// A clean result means "no trick recognised", not "safe": an honest-looking
// site can still be a bad one.

pub mod open;
pub mod qr;
#[cfg(test)]
mod tests;

use crate::inspect::{Finding,names};
use crate::processes::monitor::Severity::{Critical,Info,Warning};
use url::{Host,Url};

// a link inside a link inside a link
const MAX_NESTED:u32 = 3;
const MAX_LENGTH:usize = 16 * 1024;

#[derive(Debug,Clone,Default)]
pub struct Checked {
    // the web address, if it is one. nothing else can be opened from Petri
    pub url:Option<Url>,
    // the part of the address somebody had to register: who really runs it
    pub site:Option<String>,
    pub findings:Vec<Finding>,
}

impl Checked {
    pub fn is_dangerous(&self) -> bool {
        self.findings.iter().any(|f| f.severity == Critical)
    }
}

// Names criminals like to borrow, and where the real ones live. The names
// people type passwords and card numbers into matter most.
const BRANDS:&[(&str,&[&str])] = &[
    ("google",&["google.com","withgoogle.com","youtube.com","google"]),
    ("gmail",&["gmail.com"]),
    ("youtube",&["youtube.com"]),
    ("microsoft",&["microsoft.com","microsoftonline.com"]),
    ("office365",&["office365.com","office.com"]),
    ("outlook",&["outlook.com","office.com"]),
    ("onedrive",&["live.com","onedrive.com"]),
    ("apple",&["apple.com"]),
    ("icloud",&["icloud.com","apple.com"]),
    ("amazon",&["amazon.com","amazonaws.com","aboutamazon.com"]),
    ("paypal",&["paypal.com","paypal.me","paypalobjects.com"]),
    ("facebook",&["facebook.com"]),
    ("instagram",&["instagram.com"]),
    ("whatsapp",&["whatsapp.com","whatsapp.net"]),
    ("telegram",&["telegram.org"]),
    ("linkedin",&["linkedin.com"]),
    ("tiktok",&["tiktok.com"]),
    ("snapchat",&["snapchat.com"]),
    ("discord",&["discord.com","discord.gg","discordapp.com"]),
    ("steamcommunity",&["steamcommunity.com"]),
    ("steampowered",&["steampowered.com"]),
    ("roblox",&["roblox.com"]),
    ("epicgames",&["epicgames.com"]),
    ("netflix",&["netflix.com"]),
    ("spotify",&["spotify.com"]),
    ("github",&["github.com","github.io","githubusercontent.com","github.dev"]),
    ("dropbox",&["dropbox.com"]),
    ("docusign",&["docusign.com","docusign.net"]),
    ("coinbase",&["coinbase.com"]),
    ("binance",&["binance.com"]),
    ("metamask",&["metamask.io"]),
    ("wellsfargo",&["wellsfargo.com"]),
    ("bankofamerica",&["bankofamerica.com"]),
    ("americanexpress",&["americanexpress.com"]),
    ("fedex",&["fedex.com"]),
    ("usps",&["usps.com"]),
];

const SHORTENERS:&[&str] = &[
    "bit.ly","tinyurl.com","t.co","goo.gl","is.gd","v.gd","ow.ly","buff.ly","cutt.ly","rebrand.ly","rb.gy","t.ly",
    "tiny.cc","shorturl.at","short.io","bl.ink","lnkd.in","s.id","qrco.de","qr.link","shorte.st","adf.ly","soo.gd","dub.sh",
];

pub fn check(text:&str) -> Checked {
    check_nested(text,0)
}

fn check_nested(text:&str,depth:u32) -> Checked {
    let mut checked = Checked::default();
    let findings = &mut checked.findings;
    let mut text = text.trim().to_string();
    if text.is_empty() {
        return checked;
    }
    if text.len() > MAX_LENGTH {
        findings.push(Finding::new(Critical,"Far too long to be a normal link","Petri did not read it. Very long links are used to crash or confuse programs."));
        return checked;
    }
    if text.chars().any(|c| is_hidden(c) || (c.is_control() && !c.is_whitespace())) {
        findings.push(Finding::new(Critical,"Contains invisible characters","They hide part of the link, or show it in a different order. An honest link has none."));
        text.retain(|c| !is_hidden(c) && !c.is_control());
    }

    let Some(url) = parse(&text) else {
        findings.push(Finding::new(Info,"This is not a link","Petri cannot find a web address in it."));
        return checked;
    };
    if !matches!(url.scheme(),"http" | "https") {
        findings.push(other_scheme(&url));
        return checked;
    }

    if !url.username().is_empty() || url.password().is_some() {
        findings.push(Finding::new(Critical,"The start of the link is a decoy",format!(
            "Everything before the @ is ignored. The link really goes to {}, not to what it seems to start with.",url.host_str().unwrap_or("another site"),
        )));
    }
    match url.host() {
        Some(Host::Domain(host)) => {
            let host = host.trim_end_matches('.').to_string();
            checked.site = Some(site_of(&host));
            check_name(&host,findings);
        }
        Some(Host::Ipv4(_) | Host::Ipv6(_)) => {
            checked.site = url.host_str().map(str::to_string);
            if !is_private(&url) {
                findings.push(Finding::new(Warning,"Uses a number instead of a name","Real companies use a name you can recognise. A bare number hides who is behind the site."));
            }
        }
        None => {}
    }
    if is_private(&url) {
        findings.push(Finding::new(Warning,"Points inside your own network","It opens something on your computer or home network, such as your router's settings, not a website. Be suspicious if somebody sent you this."));
    }
    if url.scheme() == "http" {
        findings.push(Finding::new(Warning,"Not encrypted","It uses http, not https. Others on the same network can read and change what you see. Never type a password there."));
    }
    if let Some(port) = url.port() {
        findings.push(Finding::new(Warning,"Uses an unusual door",format!("It connects to port {}. Normal websites do not need to say which port they use.",port)));
    }
    let file = url.path().rsplit('/').next().unwrap_or("");
    let file = decode(file);
    // endings that websites also use for ordinary pages
    let page = names::extension(&file).is_some_and(|e| ["com","js","pl","py","rb","app","run","command"].contains(&e.as_str()));
    if names::is_executable_name(&file) && !page {
        findings.push(Finding::new(Warning,"Downloads a program",format!("It leads to \"{}\". If you download it, launch it through Petri.",file)));
    }

    // google.com/url?q=https://somewhere-else
    if depth < MAX_NESTED {
        for (_,value) in url.query_pairs() {
            if !value.starts_with("http://") && !value.starts_with("https://") {
                continue;
            }
            let inner = check_nested(&value,depth + 1);
            let Some(site) = inner.site else { continue };
            if checked.site.as_ref() == Some(&site) {
                continue;
            }
            findings.push(Finding::new(Warning,format!("May pass you on to {}",site),"There is a second link inside this one. A trusted site at the front can be used to carry you somewhere else.").at(value.to_string()));
            findings.extend(inner.findings.into_iter().filter(|f| f.severity == Critical));
        }
    }
    checked.url = Some(url);
    findings.sort_by(|a,b| b.severity.cmp(&a.severity));
    checked
}

// characters that take up no space or change the reading direction
fn is_hidden(c:char) -> bool {
    matches!(c,'\u{ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
}

// Browsers accept "example.com/page" as well, so read that as https.
fn parse(text:&str) -> Option<Url> {
    let scheme_end = text.find(':');
    // "localhost:8080" and "example.com:443" are a name and a port
    let names_a_port = scheme_end.is_some_and(|at| {
        let port:String = text[at + 1..].chars().take_while(|c| !matches!(c,'/' | '?' | '#')).collect();
        !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) && !matches!(&text[..at].to_lowercase()[..],"tel" | "sms")
    });
    if !names_a_port && let Ok(url) = Url::parse(text) {
        return Some(url);
    }
    if text.contains(char::is_whitespace) || !(text.contains('.') || names_a_port) {
        return None;
    }
    Url::parse(&format!("https://{}",text)).ok()
}

fn other_scheme(url:&Url) -> Finding {
    match url.scheme() {
        "javascript" | "vbscript" | "data" => Finding::new(Critical,"This is code, not a link","Opening it would run or show something hidden in the link itself. Fake login pages are made this way."),
        "file" => Finding::new(Critical,"Opens a file, not a website","It points at a file on your computer or on a shared folder. On Windows, that can send your login to a stranger."),
        "tel" => Finding::new(Warning,"Calls a phone number",format!("It would call {}. Some numbers cost a lot of money, and some belong to fake help desks.",url.path())),
        "sms" | "smsto" => Finding::new(Warning,"Writes a text message",format!("It would start a message to {}. Read it before you send it: some numbers cost money.",decode(url.path()))),
        "mailto" => Finding::new(Info,"Writes an email",format!("To {}.",decode(url.path()))),
        "about" | "blob" | "view-source" => Finding::new(Warning,"Not a website","This only means something inside a browser."),
        "ftp" => Finding::new(Warning,"An old kind of download link","It uses FTP, which is not encrypted. Browsers no longer open these."),
        scheme if scheme.starts_with("ms-") || scheme.starts_with("search") => Finding::new(Critical,"Controls a part of Windows",format!("Links starting with \"{}:\" start a Windows tool with settings chosen by whoever wrote the link. They have been used to take over computers.",scheme)),
        scheme => Finding::new(Warning,"Opens another program",format!("Links starting with \"{}:\" are handed to an app on your computer. Only continue if you know which one.",scheme)),
    }
}

// "shop.example.co.uk" belongs to whoever registered "example.co.uk". The list
// of endings that anybody can register under comes with the psl crate.
fn site_of(host:&str) -> String {
    psl::domain_str(host).unwrap_or(host).to_string()
}

// this computer, or the network around it
pub fn is_private(url:&Url) -> bool {
    match url.host() {
        Some(Host::Domain(host)) => {
            let host = host.trim_end_matches('.');
            host == "localhost" || !host.contains('.') || [".localhost",".local",".lan",".internal",".home.arpa"].iter().any(|end| host.ends_with(end))
        }
        Some(Host::Ipv4(ip)) => private_v4(ip),
        Some(Host::Ipv6(ip)) => {
            let first = ip.segments()[0];
            ip.is_loopback() || ip.is_unspecified() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80
                || ip.to_ipv4_mapped().is_some_and(private_v4)
        }
        None => false,
    }
}

fn private_v4(ip:std::net::Ipv4Addr) -> bool {
    let [a,b,..] = ip.octets();
    // 100.64/10 is shared by internet providers and used by private networks
    ip.is_private() || ip.is_loopback() || ip.is_link_local() || a == 0 || ip.is_broadcast() || (a == 100 && (64..128).contains(&b))
}

// ---------------------------------------------------------- look-alike names

fn check_name(host:&str,findings:&mut Vec<Finding>) {
    let site = site_of(host);
    if SHORTENERS.contains(&site.as_str()) {
        findings.push(Finding::new(Warning,"A short link hides where it goes","Anything could be behind it. Use \"Show where it ends\" to find out without opening it."));
    }
    if host.ends_with(".onion") {
        findings.push(Finding::new(Info,"Only opens in Tor Browser","Addresses ending in .onion exist only inside the Tor network."));
        return;
    }

    let (shown,_) = idna::domain_to_unicode(host);
    let looks_like = to_latin(&shown);
    if !shown.is_ascii() {
        let disguised = shown.split('.').any(|label| {
            let foreign = label.chars().any(is_lookalike_script);
            // Latin mixed with Cyrillic or Greek, or a word made only of
            // letters that have a Latin twin
            foreign && (label.chars().any(|c| c.is_ascii_alphabetic()) || to_latin(label).is_ascii())
        }) && shown.rsplit('.').next().is_some_and(str::is_ascii);
        if disguised {
            findings.push(Finding::new(Critical,"Disguised with look-alike letters",format!("It looks like \"{}\", but some letters come from another alphabet. It is a different site, whose real name is {}.",looks_like,host)));
            return;
        }
        findings.push(Finding::new(Info,"Uses letters outside English",format!("The name is {}. That is normal in many languages, but accents can also be used to imitate a site.",shown)));
    }

    if BRANDS.iter().any(|(_,own)| own.contains(&site.as_str())) {
        return;
    }
    let ending = psl::suffix_str(&site).unwrap_or("").to_string();
    let registered = to_latin(&idna::domain_to_unicode(&site).0);
    let registered = registered.strip_suffix(&format!(".{}",ending)).unwrap_or(&registered).to_string();
    for (brand,own) in BRANDS {
        let real = own[0];
        // google.de is Google; google.top may not be
        if registered == *brand && shown.is_ascii() {
            let country = ending.rsplit('.').next().is_some_and(|e| e.len() == 2);
            findings.push(if country {
                Finding::new(Info,format!("Check that this is the real {}",brand),format!("It has a country ending. Their main address is {}.",real))
            } else {
                Finding::new(Warning,format!("May not be the real {}",brand),format!("Their address is {}. Anybody can register the same name with another ending.",real))
            });
            return;
        }
        let words:Vec<&str> = looks_like.split(['.','-']).chain([registered.as_str()]).collect();
        if words.iter().any(|word| imitates(word,brand)) || (registered == *brand && !shown.is_ascii()) {
            findings.push(Finding::new(Critical,format!("Imitates {}",brand),format!("The name is made to look like {}, but it belongs to {}.",real,site)));
            return;
        }
        if words.contains(brand) {
            findings.push(Finding::new(Warning,format!("Mentions {}, but is not theirs",brand),format!("What counts is the end of the name: this belongs to {}, not {}.",site,real)));
            return;
        }
        if brand.len() >= 6 && one_typo(&registered,brand) {
            findings.push(Finding::new(Warning,format!("Almost spells {}",brand),format!("One letter is different. The real address is {}, this is {}.",real,site)));
            return;
        }
    }
}

// digits and pairs of letters that pass for another letter: paypa1, rnicrosoft
fn imitates(word:&str,brand:&str) -> bool {
    if word == brand || word.len() < 4 {
        return false;
    }
    let plain = |one:&str| word.replace("rn","m").replace("vv","w").replace('0',"o").replace('3',"e").replace('5',"s").replace('1',one);
    // "office365" really has digits, so compare it as it is too
    [plain("l"),plain("i")].iter().any(|w| w == brand)
}

// one letter added, missing, changed, or two swapped
fn one_typo(a:&str,b:&str) -> bool {
    let (a,b):(Vec<char>,Vec<char>) = (a.chars().collect(),b.chars().collect());
    if a == b || a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    let start = a.iter().zip(&b).take_while(|(x,y)| x == y).count();
    let (a,b) = (&a[start..],&b[start..]);
    let rest = |x:&[char],n:usize| x.get(n..).unwrap_or(&[]).to_vec();
    rest(a,1) == rest(b,1) || rest(a,1) == b || a == rest(b,1)
        || (a.len() >= 2 && b.len() >= 2 && a[0] == b[1] && a[1] == b[0] && a[2..] == b[2..])
}

fn is_lookalike_script(c:char) -> bool {
    matches!(c as u32,0x370..=0x3ff | 0x400..=0x52f | 0x530..=0x58f)
}

// each letter's Latin twin, where it has one
fn to_latin(text:&str) -> String {
    text.chars()
        .map(|c| match c {
            'а' | 'α' | 'ɑ' | 'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ạ' => 'a',
            'в' | 'ь' => 'b',
            'с' | 'ϲ' | 'ç' | 'ć' | 'č' => 'c',
            'ԁ' | 'đ' => 'd',
            'е' | 'ё' | 'є' | 'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ẹ' | 'ė' => 'e',
            'ɡ' | 'ġ' | 'ğ' => 'g',
            'һ' | 'н' | 'հ' => 'h',
            'і' | 'ї' | 'ι' | 'ı' | 'ì' | 'í' | 'î' | 'ï' | 'ī' | 'ị' => 'i',
            'ј' | 'ϳ' => 'j',
            'к' | 'κ' => 'k',
            'ӏ' | 'ł' | 'ḷ' => 'l',
            'м' => 'm',
            'ո' | 'ñ' | 'ń' | 'ṇ' | 'η' => 'n',
            'о' | 'ο' | 'σ' | 'օ' | 'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ọ' => 'o',
            'р' | 'ρ' => 'p',
            'ԛ' => 'q',
            'г' => 'r',
            'ѕ' | 'ś' | 'ş' | 'ș' | 'š' | 'ṣ' => 's',
            'т' | 'τ' | 'ț' | 'ţ' => 't',
            'υ' | 'ս' | 'ù' | 'ú' | 'û' | 'ü' | 'ū' | 'ụ' => 'u',
            'ν' | 'ѵ' => 'v',
            'ԝ' | 'ω' => 'w',
            'х' | 'χ' => 'x',
            'у' | 'γ' | 'ý' | 'ÿ' => 'y',
            'ź' | 'ż' | 'ž' => 'z',
            other => other,
        })
        .collect()
}

// %41 -> A, for showing to people
pub(crate) fn decode(text:&str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = (bytes[at] == b'%').then(|| text.get(at + 1..at + 3)).flatten().and_then(|h| u8::from_str_radix(h,16).ok());
        match hex {
            Some(byte) => {
                out.push(byte);
                at += 3;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
