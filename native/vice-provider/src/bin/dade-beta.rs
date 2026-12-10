#[cfg(any(target_os="macos",target_os="windows"))]
fn main(){
    use std::io::Read;
    let result=(||->Result<serde_json::Value,String>{
        let mut raw=Vec::new();
        std::io::stdin().take(1_000_001).read_to_end(&mut raw).map_err(|e|e.to_string())?;
        if raw.len()>1_000_000{return Err("request exceeds size limit".into());}
        let value:serde_json::Value=serde_json::from_slice(&raw).map_err(|_|"invalid request")?;
        let home=value.get("home").and_then(serde_json::Value::as_str).ok_or("missing profile path")?;
        dade_provider::desktop_beta::run(std::path::Path::new(home),&value)
    })();
    match result{
        Ok(value)=>println!("{}",value),
        Err(_)=>{eprintln!("Deeds activation operation failed");std::process::exit(1);}
    }
}
#[cfg(not(any(target_os="macos",target_os="windows")))]
fn main(){eprintln!("Deeds desktop beta supports macOS and Windows");std::process::exit(1);}
