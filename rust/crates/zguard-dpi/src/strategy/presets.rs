pub const DPI_CONFIG_FILE: &str = "dpi-config.lua";

pub const DEFAULT_DPI_CONFIG_LUA: &str = r#"-- Z-Guard DPI Config (zapret2 / Lua)
-- Совместим с флагами zapret2 / winws2 и конфигами сообщества.
-- Нажмите «Сохранить и применить» — изменения применятся без разрыва туннеля.

zguard = {
  autohostlist = {
    enabled = true,
    fail_threshold = 3,
    fail_time = 60,
    stall_timeout_secs = 5,
  },

  zapret2 = [[
--filter-tcp=443 --filter-l7=tls --hostlist=direct-dpi.txt --out-range=-d10 --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6 --lua-desync=multisplit:pos=1,midsld
--new
--filter-tcp=2053,2083,2087,2096,8443 --filter-l7=tls --hostlist=direct-dpi.txt --out-range=-d10 --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6
--new
--filter-udp=443 --filter-l7=quic --hostlist=direct-dpi.txt --out-range=-d10 --payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=11
--new
--filter-udp=19294-19344,50000-65535 --filter-l7=discord,stun --payload=discord_ip_discovery,stun --lua-desync=fake:blob=fake_default_quic:repeats=6
--new
--filter-tcp=443 --filter-l7=tls --hostlist-exclude=direct-dpi.txt --hostlist-exclude=vpn-domains.txt --hostlist-auto=autohostlist.txt --hostlist-auto-fail-threshold=3 --hostlist-auto-fail-time=60 --out-range=-d10 --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld
  ]]
}
"#;

pub const PRESET_AGGRESSIVE_LUA: &str = r#"-- Z-Guard DPI Config — Усиленный (ТСПУ / жёсткий DPI)
zguard = {
  autohostlist = {
    enabled = true,
    fail_threshold = 2,
    fail_time = 60,
    stall_timeout_secs = 4,
  },

  zapret2 = [[
--filter-tcp=443 --filter-l7=tls --hostlist=direct-dpi.txt --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:ip_ttl=6:badsum:tcp_md5:tcp_seq=-10000:repeats=2 --lua-desync=multidisorder:pos=1,sniext+1,midsld
--new
--filter-udp=443 --filter-l7=quic --hostlist=direct-dpi.txt --out-range=-d10 --payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=12
--new
--filter-udp=19294-19344,50000-65535 --filter-l7=discord,stun --payload=discord_ip_discovery,stun --lua-desync=fake:blob=fake_default_quic:repeats=6
--new
--filter-tcp=443 --filter-l7=tls --hostlist-exclude=direct-dpi.txt --hostlist-exclude=vpn-domains.txt --hostlist-auto=autohostlist.txt --hostlist-auto-fail-threshold=2 --hostlist-auto-fail-time=60 --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:badsum:tcp_seq=-10000 --lua-desync=multidisorder:pos=1,sniext+1,midsld
  ]]
}
"#;

pub const PRESET_SOFT_SPLIT_LUA: &str = r#"-- Z-Guard DPI Config — Мягкий split (без fake-пакетов)
zguard = {
  autohostlist = {
    enabled = true,
    fail_threshold = 3,
    fail_time = 60,
    stall_timeout_secs = 5,
  },

  zapret2 = [[
--filter-tcp=443,2053,2083,2087,2096,8443 --filter-l7=tls --hostlist=direct-dpi.txt --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld
--new
--filter-udp=19294-19344,50000-65535 --filter-l7=discord,stun --payload=discord_ip_discovery,stun --lua-desync=fake:blob=fake_default_quic:repeats=6
--new
--filter-tcp=443 --filter-l7=tls --hostlist-exclude=direct-dpi.txt --hostlist-exclude=vpn-domains.txt --hostlist-auto=autohostlist.txt --hostlist-auto-fail-threshold=3 --hostlist-auto-fail-time=60 --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld
  ]]
}
"#;

pub const PRESET_RAW_CLI: &str = r#"# Чистый формат аргументов zapret2 / winws2 (можно вставлять прямо из сообщества)
--filter-tcp=443 --filter-l7=tls --hostlist=direct-dpi.txt --out-range=-d10 --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6 --lua-desync=multisplit:pos=1,midsld
--new
--filter-tcp=2053,2083,2087,2096,8443 --filter-l7=tls --hostlist=direct-dpi.txt --out-range=-d10 --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6
--new
--filter-udp=443 --filter-l7=quic --hostlist=direct-dpi.txt --out-range=-d10 --payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=11
--new
--filter-udp=19294-19344,50000-65535 --filter-l7=discord,stun --payload=discord_ip_discovery,stun --lua-desync=fake:blob=fake_default_quic:repeats=6
--new
--filter-tcp=443 --filter-l7=tls --hostlist-exclude=direct-dpi.txt --hostlist-exclude=vpn-domains.txt --hostlist-auto=autohostlist.txt --hostlist-auto-fail-threshold=3 --hostlist-auto-fail-time=60 --out-range=-d10 --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld
"#;

pub const PRESET_ZAPRET1_CLASSIC: &str = r#"@echo off
chcp 65001 >nul
setlocal
pushd "%~dp0"
cd /d "%~dp0"

set BIN=%~dp0bin\
set LISTS=%~dp0lists\

start "" "%BIN%winws.exe" ^
--wf-tcp=443,2053,2083,2087,2096,8443 ^
--wf-udp=443,19294-19344,50000-65535 ^
--hostlist=%LISTS%direct-dpi.txt ^
--hostlist-exclude=%LISTS%vpn-domains.txt ^
--hostlist-auto=%LISTS%autohostlist.txt ^
--hostlist-auto-fail-threshold=3 ^
--hostlist-auto-fail-time=60 ^
--filter-tcp=443 ^
--filter-l7=tls ^
--dpi-desync=fake,multisplit ^
--dpi-desync-fooling=md5sig,badsum,badseq ^
--dpi-desync-split-pos=1,midsld,sniext ^
--dpi-desync-repeats=6 ^
--dpi-desync-fake-tls=0x16030100a00100009c0303 ^
--new ^
--filter-udp=443 ^
--filter-l7=quic ^
--dpi-desync=fake ^
--dpi-desync-fake-quic=0x0000000000000000 ^
--new ^
--filter-udp=19294-19344,50000-65535 ^
--filter-l7=discord,stun ^
--dpi-desync=fake ^
--dpi-desync-repeats=6
"#;
