# Dedicated browser on Windows and macOS

The browser and its workers run inside a Linux network namespace containing only loopback. The browser connects to its private guest proxy. Framed traffic on standard input/output reaches a single configured HTTP CONNECT relay on the host. When that relay goes away, the guest has no physical route. The browser sets America/Los_Angeles locally. The host keeps its time zone.

### Windows

Windows apps → v2rayN native TUN or Bridge TUN → v2rayN routing → physical uplink. WFP guards physical egress. Ordinary Claude web traffic is blocked by the active routing profile. Dedicated Chrome → private guest proxy → WSL stdio → authenticated session Xray → selected node. With native Xray TUN, the session uses 1081 for transport to the selected node. One TUN is active at a time.

Prerequisites: working WSL2/WSLg, a Debian guest registered as BridgeChrome, iproute2, util-linux, tzdata, Python 3, a non-root user named bridgechrome with a writable home, and google-chrome on PATH. Install Chrome for the guest architecture and CJK fonts if needed. Install src/tun_controller/bridge_wsl.py as /opt/bridge-chrome/bridge_wsl.py in the guest. In the working-directory console, enable the guard, confirm the TUN, enable web isolation and reload the active route if needed. Launch from the Claude browser tab. Remember login uses a dedicated profile; temporary sessions use incognito.

For the optional acceptance test install tests/verify_browser_session.py as /opt/bridge-chrome/verify_wsl.py beside the guest module. On Windows run that test with Python, passing first, again, private, then return as the first argument and the same fresh UUID as the second. This exercises real Chrome, cookie retention, page and Worker time zones, relay failure and attempted direct connections using test servers.

### macOS native Chrome

Double-click `macos/native-browser.command` and enter the port of a local HTTP CONNECT proxy. The launcher prompts for an IANA time zone, a browser language, the session mode, an initial window layout, and a User-Agent. The narrow preview starts a 500-pixel-wide Chrome window for checking responsive layouts. Narrow layout defaults to a mobile User-Agent; desktop layout defaults to the browser's own User-Agent. The User-Agent answer overrides that default independently of the window width. Normal browsing through the proxy can also request mobile UA with `--mobile-ua`. The mobile UA uses the same private Chrome debugging pipe as the local mobile fixture to apply `Emulation.setUserAgentOverride` with `Sec-CH-UA-Mobile: ?1` to every page target, including tabs and popups opened later. It uses a realistic Android Chrome UA without the local test marker. The session first starts with Chrome's renderer and network sandboxes intact; it waits for a startup handshake confirming the UA override was applied. Only if that handshake fails — for example Chrome versions that crash on `setUserAgentOverride` — does the launcher automatically retry with `--no-sandbox`, and it reports the fallback on stderr. A successful start never disables the sandbox. It defaults to `America/Los_Angeles`, `en-US` and incognito. Remember login uses a dedicated Chrome profile under Application Support. The launcher leaves the system proxy, system time zone and the regular Chrome profile alone.

Use a verified local proxy endpoint. The launcher gives Chrome one fixed proxy and disables the implicit loopback bypass and non-proxied WebRTC UDP. Its HTTP(S) fail-closed behavior applies to the launched Chrome session. It does not install a system firewall or a Network Extension.

Run `python3 tests/verify_native_macos_browser.py` on a Mac with Google Chrome installed. The headless Chrome test exercises the launcher arguments in two time zones and languages. It confirms that the browser reaches a test relay, then closes the relay including any preconnected sockets. After the cut, it requires both HTTP and HTTPS requests to fail and a directly reachable witness to report zero browser connections.

Choose **本地 UA 测试** in the launcher and select the desktop or mobile test UA. A temporary headless Chrome process sends a request to the built-in loopback fixture. The report displays the `User-Agent` and `Sec-CH-UA-Mobile` headers received by that fixture. The desktop fixture uses the browser's own UA and expects `Sec-CH-UA-Mobile: ?0`. The mobile fixture uses Node.js and a private Chrome debugging pipe to apply its UA string and mobile Client Hint to a single loopback target. It expects `Sec-CH-UA-Mobile: ?1`. The report opens in a separate temporary Chrome profile. The local listener serves only the probe and report pages and does not forward requests.

### macOS Debian VM preview

This is a host launcher for an existing graphical Debian VM, including arm64 Debian Chromium on Apple Silicon. It does not install the VM or a macOS system-wide guard. The window appears in the VM console. A local HTTP CONNECT relay must already be running on the Mac. If ordinary access to Claude is blocked, choose a dedicated permitted relay. Do not give the guest browser the ordinary blocked proxy. Mac desktop and SSH lifecycle have not been validated on physical Mac hardware.

1. Create a dedicated Debian graphical VM. Install chromium, python3, iproute2, util-linux, openssh-server, sudo, tzdata and fonts-noto-cjk in the guest. Log into an X11 desktop as bridgechrome. This preview expects display :0 with a working /home/bridgechrome/.Xauthority. Verify that the desktop user can open an X client there.
2. In the guest, install the two files below as root, into a root-owned directory. Allow the SSH user passwordless sudo for the installed launch-guest command only. The wrapper accepts only its optional remember-login flag and drops privileges before starting Chromium.

       sudo install -d -m 755 /opt/bridge-chrome
       sudo install -m 644 src/tun_controller/bridge_wsl.py /opt/bridge-chrome/
       sudo install -m 755 macos/launch-guest /opt/bridge-chrome/

3. Set up an SSH alias for the VM with key authentication and verify its host key. On the Mac run the following from the repository with the actual relay port.

       python3 macos/launch.py MY_VM --proxy-port PORT --remember-login

   Omit --remember-login for a fresh incognito session. Add --authenticated if the host HTTP proxy requires username session and a password. Keep the launcher running until the browser closes. The SSH stream carries only proxy frames and connects to the configured loopback port. No public proxy listener is created.

The profile remembers cookies until expiry or revocation by the website. Neither platform guarantees continued login.

### Proposed remote control from DSH Go

The proposed mobile interface lets DSH Go control a desktop browser extension. A user selects a paired Windows or Mac host and attaches to its dedicated browser session. The desktop launcher owns the browser process and profile. The extension handles browser-side control, and DSH Go presents the session on the phone.

The desktop sends the dedicated browser view to DSH Go, including sign-in popups that belong to the session. DSH Go sends taps, scrolling and text input back to the desktop. A mobile disconnect detaches the view and leaves the desktop session running. Website connections continue through the desktop proxy. Cookies stay in the desktop profile, and the browser's time zone and proxy-failure behavior remain under desktop control.

This is a design proposal. The pairing, display transport, popup capture and input integration still need validation against the DSH and DSH Go implementations. The current release does not include a mobile control endpoint.
