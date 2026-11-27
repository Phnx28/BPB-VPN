%{!?bpb_version:%global bpb_version 0.0.0}
%{!?bpb_stage:%global bpb_stage %{_builddir}/stage}
%global debug_package %{nil}
# The Tor expert bundle ships its own libevent and OpenSSL. They are private to
# /usr/lib/bpb/data/bpb and must not become system-wide package Provides.
%global __provides_exclude_from ^/usr/lib/bpb/data/bpb/.*$
%global __requires_exclude_from ^/usr/lib/bpb/data/bpb/.*$

Name:           bpb
Version:        %{bpb_version}
Release:        1%{?dist}
Summary:        VPN client for Cloudflare, Psiphon, Tor and SSH
License:        GPL-3.0-or-later
URL:            https://github.com/bia-pain-bache/BPB-VPN
BuildArch:      x86_64

Requires:       gtk3
Requires:       polkit
Requires:       systemd
Requires:       nftables
Requires:       libevent
Requires:       openssl-libs
Requires:       zlib
Requires:       libsecret
Requires:       libglvnd-gles
Requires:       hicolor-icon-theme
Recommends:     zbar
Suggests:       ffmpeg-free

%description
BPB is a VPN client for Cloudflare Workers and Pages, WARP, MASQUE, Psiphon,
Tor and SSH, powered by Xray-core. This package contains the desktop app, the
unprivileged bpb-session network core and the bpb-net polkit helper that creates
the tunnel. In proxy mode the session runs as the desktop user; in VPN mode it
runs as the dedicated bpb-session account.

%pre
# systemd-sysusers is a hard dependency: without the account, VPN mode fails
# closed and the failure must show up here rather than at connect time.
if ! command -v systemd-sysusers >/dev/null 2>&1; then
    echo 'bpb: systemd-sysusers is required to create the bpb-session account' >&2
    exit 1
fi
printf '%s\n' 'u bpb-session - "BPB session" /var/lib/bpb /usr/sbin/nologin' |
    systemd-sysusers --replace=/usr/lib/sysusers.d/bpb-session.conf -

%install
rm -rf %{buildroot}
cp -a %{bpb_stage}/. %{buildroot}/

%check
test -f %{buildroot}/usr/lib/bpb/bpb
test -f %{buildroot}/usr/lib/bpb/bpb-session
test -f %{buildroot}%{_libexecdir}/bpb-net
test -f %{buildroot}/usr/lib/bpb/data/bpb/geoip.dat
test -f %{buildroot}%{_datadir}/polkit-1/actions/org.bpb.net.policy
test -f %{buildroot}%{_sysusersdir}/bpb-session.conf
# jni is Android-only; an unused copy would add an unsatisfiable libjvm.so
# dependency to this RPM.
test ! -e %{buildroot}/usr/lib/bpb/lib/libdartjni.so

%files
%{_bindir}/bpb
/usr/lib/bpb
%{_libexecdir}/bpb-net
%{_datadir}/applications/com.bpb.bpb.desktop
%{_datadir}/icons/hicolor/192x192/apps/bpb.png
%{_datadir}/metainfo/com.bpb.bpb.metainfo.xml
%{_datadir}/polkit-1/actions/org.bpb.net.policy
%{_sysusersdir}/bpb-session.conf
%license %{_datadir}/licenses/bpb

%changelog
* Fri Nov 27 2026 BPB contributors <noreply@github.com> - %{version}-1
- Linux desktop app, unprivileged bpb-session, polkit helper and runtime assets.
