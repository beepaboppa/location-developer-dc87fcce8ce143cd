from pathlib import Path
p=Path("idevice/src/remote_pairing/responder.rs")
s=p.read_text()
replacements={
'Waiting for device handshake request':'PAIR_STAGE_HANDSHAKE_WAIT',
'Sending handshake response: {response:#?}':'PAIR_STAGE_HANDSHAKE_REPLY',
'Waiting for pair-setup M1':'PAIR_STAGE_M1_WAIT',
'Sending pair-setup M2 (salt + B)':'PAIR_STAGE_M2_SEND',
'Waiting for pair-setup M3':'PAIR_STAGE_M3_WAIT',
'Sending pair-setup M4 (server proof)':'PAIR_STAGE_M4_SEND',
'Waiting for pair-setup M5 (device identity)':'PAIR_STAGE_M5_WAIT',
'Sending pair-setup M6 (our identity)':'PAIR_STAGE_M6_SEND',
'SRP client proof verification failed (wrong PIN?)':'PAIR_STAGE_PROOF_FAILED',
'Failed to decrypt pair-setup M5: {e:?}':'PAIR_STAGE_IDENTITY_DECRYPT_FAILED',
'Decrypted device identity TLV: {device_tlv:#?}':'PAIR_STAGE_IDENTITY_RECEIVED',
}
for old,new in replacements.items():
    assert old in s, old
    s=s.replace('"'+old+'"','"'+new+'"')
# Use a dedicated tracing target and only enable this target in the file subscriber.
for new in replacements.values():
    s=s.replace('debug!("'+new+'")','debug!(target: "pairing_safe_stage", "'+new+'")').replace('warn!("'+new+'")','warn!(target: "pairing_safe_stage", "'+new+'")')
p.write_text(s)
p=Path("ffi/src/logging.rs")
s=p.read_text(); assert 'EnvFilter::new(file_filter)' in s
p.write_text(s.replace('EnvFilter::new(file_filter)','EnvFilter::new("off,pairing_safe_stage=debug")'))
# Add coarse, non-secret trace milestones and enforce verification-only reconnects.
p=Path("ffi/src/tunnel_provider.rs")
s=p.read_text()
for name in ("tunnel_create_usb","tunnel_create_remotexpc","tunnel_create_rppairing"):
    start=s.index('pub unsafe extern "C" fn '+name+'(')
    end=s.index('    match res {',start)
    part=s[start:end]
    part=part.replace('let res = run_sync_local(async {','let res = run_sync_local(async {\n        tokio::time::timeout(std::time::Duration::from_secs(35), async {',1)
    close=part.rfind('    });')
    assert close>=0
    part=part[:close]+'        }).await.map_err(|_| IdeviceError::Timeout)?\n    });'+part[close+7:]
    old='rpc.connect(rpf, async || get_pin(pin_callback, &ctx))\n            .await?;'
    if name!='tunnel_create_usb':
        assert old in part
        part=part.replace(old,'tracing::debug!(target: "pairing_safe_stage", "TUNNEL_STAGE_VERIFY");\n        rpc.attempt_pair_verify().await?;\n        rpc.validate_pairing(rpf).await?;\n        tracing::debug!(target: "pairing_safe_stage", "TUNNEL_STAGE_VERIFIED");')
    s=s[:start]+part+s[end:]
for old,new in [
 ('let tunnel_port = rpc.create_tcp_listener().await?;', 'tracing::debug!(target: "pairing_safe_stage", "TUNNEL_STAGE_LISTENER");\n    let tunnel_port = rpc.create_tcp_listener().await?;'),
 ('let tunnel = connect_tls_psk_tunnel_native(tunnel_stream, rpc.encryption_key()).await?;', 'tracing::debug!(target: "pairing_safe_stage", "TUNNEL_STAGE_TLS");\n    let tunnel = connect_tls_psk_tunnel_native(tunnel_stream, rpc.encryption_key()).await?;'),
 ('let handshake = RsdHandshake::new(rsd_stream).await?;', 'tracing::debug!(target: "pairing_safe_stage", "TUNNEL_STAGE_RSD");\n    let handshake = RsdHandshake::new(rsd_stream).await?;')]:
    assert old in s
    s=s.replace(old,new)
p.write_text(s)
# Bound waits on the DVT setup and commands. Caller discards failed session.
for file in ('ffi/src/dvt/remote_server.rs','ffi/src/dvt/location_simulation.rs','ffi/src/location_simulation.rs'):
    p=Path(file); s=p.read_text()
    if file.endswith('remote_server.rs'):
        old='run_sync_local(async move {'
        s=s.replace(old,old+'\n            tokio::time::timeout(std::time::Duration::from_secs(20), async {',1)
        old='            Ok(rs_client)\n        });'
        assert old in s
        s=s.replace(old,'            Ok(rs_client)\n            }).await.map_err(|_| IdeviceError::Timeout)?\n        });',1)
    elif 'dvt/' in file:
        for expr in ['LocationSimulationClient::new(server)','client.clear()','client.set(latitude, longitude)']:
            old=expr+'.await'
            assert old in s
            s=s.replace(old,'tokio::time::timeout(std::time::Duration::from_secs(15), '+expr+').await.map_err(|_| idevice::IdeviceError::Timeout)?')
    else:
        for expr in ['LocationSimulationService::connect(provider_ref)','client_ref.clear()','client_ref.set(&latitude, &longitude)']:
            old=expr+'.await'
            if old in s:
                s=s.replace(old,'tokio::time::timeout(std::time::Duration::from_secs(15), '+expr+').await.map_err(|_| IdeviceError::Timeout)?')
    p.write_text(s)

# Cap the native accepted-socket handshake as well.
p=Path("ffi/src/pairing_host.rs")
s=p.read_text()
old='        let peer_device = host\n            .accept(&mut pairing_file, move |pin| async move {\n                if let (Some(cb), Ok(pin)) = (pin_cb, CString::new(pin)) {\n                    cb(pin.as_ptr(), pin_ctx.0);\n                }\n            })\n            .await?;'
new='        let peer_device = tokio::time::timeout(std::time::Duration::from_secs(95), host\n            .accept(&mut pairing_file, move |pin| async move {\n                if let (Some(cb), Ok(pin)) = (pin_cb, CString::new(pin)) {\n                    cb(pin.as_ptr(), pin_ctx.0);\n                }\n            })).await.map_err(|_| IdeviceError::Timeout)??;'
assert old in s
p.write_text(s.replace(old,new))
