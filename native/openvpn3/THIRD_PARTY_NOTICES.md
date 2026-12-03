# Third-party notices: OpenVPN upstream

## OpenVPN 3 Core

- Project: OpenVPN 3
- Upstream: https://github.com/OpenVPN/openvpn3
- Pinned source commit: `662d07ea8d5b52103ff9d02c084fdd60892bb363`
- Selected license: Mozilla Public License 2.0 (MPL-2.0)
- License text: `app/src/main/assets/third_party_licenses/OpenVPN-3-MPL-2.0.txt`

OpenVPN 3 is dual-licensed upstream under AGPL-3.0-only or MPL-2.0. MadShield
selects MPL-2.0 for this component. The upstream source is not modified; the
local JNI adapter and CMake wrapper are maintained in this repository.

## Aether core (existing dependency)

- Project: Aether
- Upstream: https://github.com/CluvexStudio/Aether
- Pinned source commit: `d58f9d568083129ce2c767c85054021eb3ee6a38`
- License: GNU Affero General Public License v3.0 (AGPL-3.0)
- License text: `app/src/main/assets/third_party_licenses/Aether-AGPL-3.0.txt`

The MadShield repository currently declares GPL-3.0. AGPLv3 includes a
compatibility provision for GPLv3, but the combined application may need to be
conveyed under AGPLv3. Confirm project-level licensing and source-availability
obligations before publishing binaries. This notice is not legal advice.
