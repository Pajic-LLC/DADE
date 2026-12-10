//! First-party temporary activation bridge. No networking or private key export.
use std::{fs,io::Write,path::Path};
use ciborium::value::Value;
use p256::{PublicKey,pkcs8::{EncodePublicKey,LineEnding},elliptic_curve::sec1::ToEncodedPoint};
use rand_core::{OsRng,RngCore};
use serde_json::{Value as Json,json};
use crate::{device_signer,protocol,store,protected_state,verify_temporary_retail,verify_retail,TemporaryPolicy,DecisionCode};

fn asset_id(input:&Json)->Result<&str,String>{
    let asset=field(input,"asset")?;
    if asset.is_empty()||asset.len()>255||!asset.as_bytes()[0].is_ascii_alphanumeric()||!asset.bytes().all(|c|c.is_ascii_alphanumeric()||b"._-".contains(&c)){return Err("invalid asset ID".into());}
    Ok(asset)
}
fn random<const N:usize>() -> [u8;N] { let mut bytes=[0u8;N]; OsRng.fill_bytes(&mut bytes); bytes }
fn field<'a>(v:&'a Json,k:&str)->Result<&'a str,String>{v.get(k).and_then(Json::as_str).ok_or_else(||format!("missing {k}"))}
fn bytes(v:&Json,k:&str,max:usize)->Result<Vec<u8>,String>{
    let s=field(v,k)?; if s.is_empty()||s.len()>max*2{return Err("credential length invalid".into());}
    hex::decode(s).map_err(|_|"invalid hexadecimal credential".into())
}
fn fixed<const N:usize>(v:&Json,k:&str)->Result<[u8;N],String>{bytes(v,k,N)?.try_into().map_err(|_|"credential length invalid".into())}
fn cbor(v:Value)->Result<Vec<u8>,String>{protocol::encode_canonical(&v).map_err(|e|e.to_string())}
fn i(n:u64)->Value{Value::Integer(n.into())}
fn b(v:&[u8])->Value{Value::Bytes(v.to_vec())}
fn map(v:Vec<(u64,Value)>)->Value{Value::Map(v.into_iter().map(|(k,v)|(i(k),v)).collect())}
fn cose(key:&PublicKey)->Result<Value,String>{protocol::public_key_cose_value(key).map_err(|e|e.to_string())}
fn signed(signer:&dyn device_signer::DeviceSigner,payload:Value)->Result<Vec<u8>,String>{
    let kid=protocol::key_id(&signer.public_key()).map_err(|e|e.to_string())?;
    let h=cbor(map(vec![(1,Value::Integer((-7i64).into())),(4,b(&kid))]))?;
    let p=cbor(payload)?;
    let message=cbor(Value::Array(vec![Value::Text("Signature1".into()),b(&h),b(&[]),b(&p)]))?;
    let sig=signer.sign(&message)?;
    cbor(Value::Tag(18,Box::new(Value::Array(vec![b(&h),map(vec![]),b(&p),b(&sig)]))))
}
fn atomic(path:&Path,data:&[u8])->Result<(),String>{
    let parent=path.parent().ok_or("missing parent")?;
    fs::create_dir_all(parent).map_err(|e|e.to_string())?;
    let temp=parent.join(format!(".dade-{}.tmp",hex::encode(random::<16>())));
    let result=(||{
        let mut file=fs::OpenOptions::new().write(true).create_new(true).open(&temp).map_err(|e|e.to_string())?;
        file.write_all(data).and_then(|_|file.sync_all()).map_err(|e|e.to_string())?;
        drop(file);
        fs::rename(&temp,path).map_err(|e|e.to_string())
    })();
    if result.is_err(){let _=fs::remove_file(temp);}
    result
}
fn hexfile(path:&Path,data:&[u8])->Result<(),String>{atomic(path,hex::encode(data).as_bytes())}

#[cfg(target_os="macos")]
fn enroll(home:&Path)->Result<[u8;16],String>{
    device_signer::enroll_macos_wrapped_beta(home)
}
#[cfg(target_os="windows")]
fn enroll(home:&Path)->Result<[u8;16],String>{
    let enrollment=crate::windows_tpm_enrollment::enroll()?;
    let path=store::device_signer_path(home,&enrollment.device_id);
    atomic(&path,format!("windows-tpm-v1 {}\n",hex::encode(enrollment.key_name.as_bytes())).as_bytes())?;
    Ok(enrollment.device_id)
}
fn load(home:&Path,id:&[u8;16])->Result<Box<dyn device_signer::DeviceSigner>,String>{
    let signer=device_signer::load_device_signer_with_policy(home,id,true)?;
    if protocol::device_id(&signer.public_key()).map_err(|e|e.to_string())?!=*id{return Err("hardware key mismatch".into());}
    Ok(signer)
}
fn profile(home:&Path)->Result<Json,String>{
    let path=home.join("beta-profile.json");
    if path.exists(){
        return serde_json::from_slice(&store::read_bytes(&path,4096)?).map_err(|e|e.to_string());
    }
    let anchor=enroll(home)?;
    let controller=enroll(home)?;
    let device=enroll(home)?;
    let profile=json!({"anchor":hex::encode(anchor),"controller":hex::encode(controller),"device":hex::encode(device)});
    atomic(&path,&serde_json::to_vec(&profile).map_err(|e|e.to_string())?)?;
    Ok(profile)
}
fn chain(home:&Path,now:u64)->Result<(Vec<u8>,Vec<u8>,Vec<u8>,[u8;16],[u8;16]),String>{
    let profile=profile(home)?;
    let anchor=load(home,&fixed(&profile,"anchor")?)?;
    let controller=load(home,&fixed(&profile,"controller")?)?;
    let device_id=fixed(&profile,"device")?;
    let device=load(home,&device_id)?;
    let owner=protocol::owner_id(&anchor.public_key()).map_err(|e|e.to_string())?;
    let controller_id=protocol::controller_id(&controller.public_key()).map_err(|e|e.to_string())?;
    let owner_home=store::owner_root(home,&owner);
    let ap=owner_home.join("anchor.pem");
    let cp=owner_home.join("controller.hex");
    let dp=owner_home.join("device-authorization.hex");
    let anchor_pem=anchor.public_key().to_public_key_pem(LineEnding::LF).map_err(|e|e.to_string())?.into_bytes();
    let (controller_raw,device_raw)=if cp.exists()&&dp.exists(){
        (store::read_hex(&cp)?,store::read_hex(&dp)?)
    } else {
        let c=signed(anchor.as_ref(),map(vec![(1,i(1)),(2,b(&random::<16>())),(3,b(&owner)),
            (4,b(&controller_id)),(5,cose(&controller.public_key())?),(6,Value::Array(vec![i(1)])),(7,i(now))]))?;
        let d=signed(controller.as_ref(),map(vec![(1,i(1)),(2,b(&random::<16>())),(3,b(&owner)),(4,b(&controller_id)),
            (5,b(&device_id)),(6,cose(&device.public_key())?),(7,Value::Array(vec![i(1)])),(8,i(now))]))?;
        atomic(&ap,&anchor_pem)?;hexfile(&cp,&c)?;hexfile(&dp,&d)?;(c,d)
    };
    let c=protocol::verify_controller_credential(&controller_raw,&anchor.public_key(),owner).map_err(|e|e.to_string())?;
    let d=protocol::verify_device_authorization(&device_raw,&c.public_key,owner,c.controller_id).map_err(|e|e.to_string())?;
    if c.controller_id!=controller_id||d.device_id!=device_id{return Err("profile authorization mismatch".into());}
    Ok((anchor_pem,controller_raw,device_raw,owner,device_id))
}
fn platform()->&'static str{if cfg!(target_os="macos"){"macos"}else{"windows"}}
fn verify(home:&Path,pin:[u8;16],now:u64,asset:&str,input:&Json)->Json{
    let mut policy=TemporaryPolicy{now,minimum_sequence:input.get("minimum_sequence").and_then(Json::as_u64).unwrap_or(0),
        last_seen_time:input.get("last_seen_time").and_then(Json::as_u64).unwrap_or(0),accepted_sequence:0,accepted_expiry:0};
    let result=verify_temporary_retail(home,asset,platform(),pin,&mut policy);
    json!({"allowed":result==DecisionCode::Owned,"decision":result as u32,"sequence":policy.accepted_sequence,"expires":policy.accepted_expiry})
}
fn permanent_result(home:&Path,pin:[u8;16],asset:&str)->Json{
    let result=verify_retail(home,asset,platform(),pin);
    json!({"allowed":result==DecisionCode::Owned,"decision":result as u32,"permanent":result==DecisionCode::Owned})
}
fn owned_device(home:&Path)->Result<[u8;16],String>{
    let path=home.join("owned-device.json");
    if path.exists(){
        let value:Json=serde_json::from_slice(&store::read_bytes(&path,4096)?).map_err(|e|e.to_string())?;
        return fixed(&value,"device");
    }
    let device=enroll(home)?;
    atomic(&path,&serde_json::to_vec(&json!({"device":hex::encode(device)})).map_err(|e|e.to_string())?)?;
    Ok(device)
}
fn optional_bytes(input:&Json,key:&str,max:usize)->Result<Option<Vec<u8>>,String>{
    if input.get(key).is_some(){bytes(input,key,max).map(Some)}else{Ok(None)}
}
fn import_owned(home:&Path,pin:[u8;16],asset_id:&str,input:&Json)->Result<Json,String>{
    // A DDC contains only the signed deed. Supporting public credentials are
    // separate. The locally enrolled hardware key never leaves this device.
    let root=bytes(input,"root",65536)?;
    let root_public=protocol::load_public_key(&root,"pinned root").map_err(|e|e.to_string())?;
    if protocol::issuer_id(&root_public).map_err(|e|e.to_string())?!=pin{return Err("issuer pin mismatch".into());}
    let deed_raw=bytes(input,"deed",65536)?;
    let _lock=protected_state::lock(home)?;
    let asset=store::asset_root(home,asset_id);
    let signing_raw=match optional_bytes(input,"signing_credential",65536)?{
        Some(v)=>v,None=>store::read_hex(&asset.join("signing-credential.hex"))?
    };
    let signing=protocol::verify_signing_credential(&signing_raw,&root_public,pin).map_err(|e|e.to_string())?;
    let deed=protocol::verify_deed(&deed_raw,&signing.signing_public_key).map_err(|e|e.to_string())?;
    if deed.asset_id!=asset_id||deed.issuer_id!=pin||deed.rights.use_mode!=0
        ||deed.issued_at<signing.valid_from||deed.issued_at>signing.valid_until{return Err("not a valid permanent deed for this product".into());}
    let owner_home=store::owner_root(home,&deed.owner_id);
    let anchor_raw=match optional_bytes(input,"anchor",65536)?{Some(v)=>v,None=>store::read_pem(&owner_home.join("anchor.pem"))?};
    let controller_raw=match optional_bytes(input,"controller",65536)?{Some(v)=>v,None=>store::read_hex(&owner_home.join("controller.hex"))?};
    let device_raw=match optional_bytes(input,"device",65536)?{Some(v)=>v,None=>store::read_hex(&owner_home.join("device-authorization.hex"))?};
    let anchor=protocol::load_public_key(&anchor_raw,"owner anchor").map_err(|e|e.to_string())?;
    if protocol::owner_id(&anchor).map_err(|e|e.to_string())?!=deed.owner_id{return Err("owner anchor mismatch".into());}
    let controller=protocol::verify_controller_credential(&controller_raw,&anchor,deed.owner_id).map_err(|e|e.to_string())?;
    let device=protocol::verify_device_authorization(&device_raw,&controller.public_key,deed.owner_id,controller.controller_id).map_err(|e|e.to_string())?;
    let signer=load(home,&device.device_id)?;
    if signer.public_key()!=device.public_key{return Err("device authorization belongs to another computer".into());}
    let issuer_home=store::issuer_root(home,&pin);
    let issuer_snapshot=match optional_bytes(input,"issuer_snapshot",65536)?{Some(v)=>Some(v),None=>store::read_optional_hex(&issuer_home.join("snapshot.hex"))?};
    let owner_snapshot=match optional_bytes(input,"owner_snapshot",65536)?{Some(v)=>Some(v),None=>store::read_optional_hex(&owner_home.join("snapshot.hex"))?};
    // Validate the complete candidate through the same retail verifier before
    // replacing the active deed. The OS high-water state is shared across
    // profiles, so staging does not bypass snapshot rollback protection.
    let stage=home.join(format!(".import-{}",hex::encode(random::<16>())));
    let result=(||{
        let stage_asset=store::asset_root(&stage,asset_id);
        let stage_issuer=store::issuer_root(&stage,&pin);
        let stage_owner=store::owner_root(&stage,&deed.owner_id);
        let descriptor=store::read_bytes(&store::device_signer_path(home,&device.device_id),4096)?;
        atomic(&store::device_signer_path(&stage,&device.device_id),&descriptor)?;
        atomic(&stage_issuer.join("root.pem"),&root)?;
        hexfile(&stage_asset.join("issuer-id.hex"),&pin)?;
        hexfile(&stage_asset.join("signing-credential.hex"),&signing_raw)?;
        hexfile(&stage_asset.join("deed.hex"),&deed_raw)?;
        atomic(&stage_owner.join("anchor.pem"),&anchor_raw)?;
        hexfile(&stage_owner.join("controller.hex"),&controller_raw)?;
        hexfile(&stage_owner.join("device-authorization.hex"),&device_raw)?;
        if let Some(v)=&issuer_snapshot{hexfile(&stage_issuer.join("snapshot.hex"),v)?;}
        if let Some(v)=&owner_snapshot{hexfile(&stage_owner.join("snapshot.hex"),v)?;}
        let decision=verify_retail(&stage,asset_id,platform(),pin);
        if decision!=DecisionCode::Owned{return Ok(json!({"allowed":false,"decision":decision as u32,"permanent":false}));}
        atomic(&issuer_home.join("root.pem"),&root)?;
        atomic(&owner_home.join("anchor.pem"),&anchor_raw)?;
        hexfile(&owner_home.join("controller.hex"),&controller_raw)?;
        hexfile(&owner_home.join("device-authorization.hex"),&device_raw)?;
        if let Some(v)=&issuer_snapshot{hexfile(&issuer_home.join("snapshot.hex"),v)?;}
        if let Some(v)=&owner_snapshot{hexfile(&owner_home.join("snapshot.hex"),v)?;}
        hexfile(&asset.join("issuer-id.hex"),&pin)?;
        hexfile(&asset.join("signing-credential.hex"),&signing_raw)?;
        hexfile(&asset.join("deed.hex"),&deed_raw)?;
        Ok(json!({"allowed":true,"decision":0,"permanent":true}))
    })();
    let _=fs::remove_dir_all(&stage);
    result
}
pub fn run(home:&Path,input:&Json)->Result<Json,String>{
    if !home.is_absolute(){return Err("absolute canonical profile path required".into());}
    let asset_id=asset_id(input)?;
    let pin=fixed(input,"issuer")?;
    let now=crate::now_unix()?;
    match field(input,"operation")?{
        "verify"=>Ok(verify(home,pin,now,asset_id,input)),
        "verify-owned"=>Ok(permanent_result(home,pin,asset_id)),
        "prepare-owned"=>{
            let _lock=protected_state::lock(home)?;
            let id=owned_device(home)?;
            let signer=load(home,&id)?;
            Ok(json!({"device_id":hex::encode(id),"public_key_sec1":hex::encode(signer.public_key().to_encoded_point(false).as_bytes()),"platform":platform()}))
        }
        "import-owned"=>import_owned(home,pin,asset_id,input),
        "prepare-purchase-sandbox"=>{
            // Dedicated ownership profile and test-only asset. The caller must
            // use the separate sandbox trust pin; no production beta enrollment.
            if asset_id!="us.pajic.chomp.sandbox"||hex::encode(pin)=="659ce993679e40805862d60d961f6ed8"{
                return Err("sandbox asset and issuer required".into());
            }
            if home.file_name().and_then(|v|v.to_str())!=Some("deeds-purchase-sandbox"){
                return Err("dedicated sandbox ownership profile required".into());
            }
            let _lock=protected_state::lock(home)?;
            let challenge=fixed(input,"challenge")?;
            let (anchor,controller,authorization,owner,device)=chain(home,now)?;
            let signer=load(home,&device)?;
            let proof=device_signer::sign_device_proof(signer.as_ref(),challenge,asset_id,owner,device)?;
            Ok(json!({"anchor":hex::encode(anchor),"controller":hex::encode(controller),"device":hex::encode(authorization),
                "proof":hex::encode(proof),"platform":platform()}))
        }
        "prepare"=>{
            let _lock=protected_state::lock(home)?;
            let challenge=fixed(input,"challenge")?;
            let (anchor,controller,authorization,owner,device)=chain(home,now)?;
            let signer=load(home,&device)?;
            let proof=device_signer::sign_device_proof(signer.as_ref(),challenge,asset_id,owner,device)?;
            Ok(json!({"anchor":hex::encode(anchor),"controller":hex::encode(controller),"device":hex::encode(authorization),
                "proof":hex::encode(proof),"platform":platform()}))
        }
        "install"=>{
            // Check issuer, deed and lease before replacing any existing credential.
            let root=bytes(input,"root",65536)?;
            let public=protocol::load_public_key(&root,"pinned root").map_err(|e|e.to_string())?;
            if protocol::issuer_id(&public).map_err(|e|e.to_string())?!=pin{return Err("issuer pin mismatch".into());}
            let deed_raw=bytes(input,"deed",65536)?;
            let signing_raw=bytes(input,"signing_credential",65536)?;
            let lease_raw=bytes(input,"lease",4096)?;
            let lease_credential_raw=bytes(input,"lease_signing_credential",65536)?;
            {
                let _lock=protected_state::lock(home)?;
                let (_,_,_,owner,device)=chain(home,now)?;
                let signing=protocol::verify_signing_credential(&signing_raw,&public,pin).map_err(|e|e.to_string())?;
                let deed=protocol::verify_deed(&deed_raw,&signing.signing_public_key).map_err(|e|e.to_string())?;
                if deed.asset_id!=asset_id||deed.issuer_id!=pin||deed.owner_id!=owner||deed.rights.use_mode!=1
                    ||deed.issued_at<signing.valid_from||deed.issued_at>signing.valid_until{return Err("deed binding mismatch".into());}
                let lease_signing=protocol::verify_signing_credential(&lease_credential_raw,&public,pin).map_err(|e|e.to_string())?;
                let lease_key=format!("lease/{}/{}/{}",hex::encode(pin),hex::encode(deed.deed_id),hex::encode(device));
                let mark=protected_state::read(&lease_key)?.unwrap_or(protected_state::Mark{sequence:0,time:0});
                protocol::verify_temporary_lease(&lease_raw,&lease_signing,&deed,device,now,mark.sequence,mark.time).map_err(|e|e.to_string())?;
                let asset=store::asset_root(home,asset_id);
                atomic(&store::issuer_root(home,&pin).join("root.pem"),&root)?;
                hexfile(&asset.join("issuer-id.hex"),&pin)?;
                hexfile(&asset.join("signing-credential.hex"),&signing_raw)?;
                hexfile(&asset.join("lease-signing-credential.hex"),&lease_credential_raw)?;
                hexfile(&asset.join("deed.hex"),&deed_raw)?;
                hexfile(&asset.join("lease.hex"),&lease_raw)?;
            }
            Ok(verify(home,pin,now,asset_id,input))
        }
        _=>Err("unknown beta activation operation".into())
    }
}
