# iOS curl CA configuration regression

Initial reproduction and iPhone validation: pp-cpp-core v6.4.0, as pinned by pp-dude PR #1011. Release fix is based on main v6.5.0 and will ship as v6.5.1. The app must also take mesh-types v2.5.0, required by core v6.5.0. Kenneth authorized merging and a new PP Dev TestFlight build after confirming new-account setup, camera and microphone tests.

1. Reproduce: add a configure-time check rejecting literal `none` / `auto` CA paths in curl's generated header. Configure the iOS app with the unpatched curl and confirm it fails. Status: passed; both CA definitions were literal `none`.
2. Fix: consume ordinary variables as well as cache entries when curl processes CA sentinels. Preserve system trust and document the vendor patch. Depends on step 1. Status: passed; green iOS configure leaves both CA macros undefined.
3. Verify: configure again, inspect the generated iOS CA definitions, build, sign and install on Kenneth's iPhone. Independently review the patch. Depends on step 2. Status: passed; Release build, signature verification and iPhone installation complete; independent review found no issue.
4. Device: confirm ordinary HTTPS reaches the server without the CA-path error; leave registration / recovery and camera interaction to Kenneth. Report the confirmed regression to Hongwei in pp-cpp-core. Depends on step 3. Status: passed for HTTPS; the new iPhone startup connected to HTTP MCP, refreshed client compatibility and changed account state from unregistered to registered, with no CA-path errors. macOS consumer configure also passed. Issue https://github.com/people-post/pp-cpp-core/issues/55 assigned to Hongwei. Recovery/camera interaction remains with Kenneth.

5. Release core: open the v6.5.1 fix PR, require its CI checks, merge and tag the checked merge commit. Status: pending.
6. App: update #1011 to the released core and required mesh-types pins, verify CI, merge, then run the PP Dev TestFlight workflow from main. Status: pending; depends on step 5.
