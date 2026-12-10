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
        Err(error)=>{
            // Only fixed codes leave the native process, never paths, keys or raw OS errors.
            let code=if error.contains("hardware unavailable"){"hardware-unavailable"}
                else if error.contains("enrollment failed")||error.contains("create Secure Enclave"){"enrollment-failed"}
                else if error.contains("restoration")||error.contains("load Secure Enclave"){"restore-failed"}
                else if error.contains("signing failed"){"signing-failed"}
                else if error.contains("helper"){"helper-unavailable"}
                else if error.contains("Keychain")||error.contains("protected retail state"){"protected-state-failed"}
                else{"native-verification-failed"};
            println!("{}",serde_json::json!({"error":code}));std::process::exit(1);
        }
    }
}
#[cfg(not(any(target_os="macos",target_os="windows")))]
fn main(){eprintln!("Deeds desktop beta supports macOS and Windows");std::process::exit(1);}
