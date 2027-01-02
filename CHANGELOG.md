# Changelog

## [0.6.1](https://github.com/unified-systems-com/regscale-tap/compare/v0.6.0...v0.6.1) (2027-01-02)


### Bug Fixes

* require tap 0.10.0 ([0eb9498](https://github.com/unified-systems-com/regscale-tap/commit/0eb94985db8be08fdb96bb7aa121da2004b20fb7))
* require tap 0.10.0 ([4e899d5](https://github.com/unified-systems-com/regscale-tap/commit/4e899d5abc626f9d70c0502027ca191b4563c4c1))

## [0.6.0](https://github.com/unified-systems-com/regscale-tap/compare/v0.5.0...v0.6.0) (2026-12-31)


### ⚠ BREAKING CHANGES

* needs tap 0.10.0-rc.1 or later and a fresh grid.

### Bug Fixes

* run on tap 0.10 ([bd47e3b](https://github.com/unified-systems-com/regscale-tap/commit/bd47e3b8f15cf5cfe734b9d9f62a566ee447e2f0))
* split the deleted-finding step out of the grid read ([0bda717](https://github.com/unified-systems-com/regscale-tap/commit/0bda717f27319c9d2cea348263737d9c9b48300f))

## [0.5.0](https://github.com/unified-systems-com/regscale-tap/compare/v0.4.6...v0.5.0) (2026-12-18)


### ⚠ BREAKING CHANGES

* regscale now requires fedramp_20x_vdr 0.6.0 (the vdr_max removal) and sends every exposure, at the worst case when the configured scheme has not evaluated it, instead of only the evaluated ones.

### Features

* pin fedramp_20x_vdr v0.6.0 in CI; every exposure is sent (Q200b) ([ecb1c8c](https://github.com/unified-systems-com/regscale-tap/commit/ecb1c8cacafc6b1c2f5aace77b22544479efab4b))
* send every exposure, at the worst case when the scheme has not evaluated it (Q200b) ([a8d3eb7](https://github.com/unified-systems-com/regscale-tap/commit/a8d3eb7b62b494bc253ecbb1f282136b6f8342dd))

## [0.4.6](https://github.com/unified-systems-com/regscale-tap/compare/v0.4.5...v0.4.6) (2026-12-17)


### Bug Fixes

* send a source exposure open while any of its findings is open ([3a43701](https://github.com/unified-systems-com/regscale-tap/commit/3a437019263c372e66f3e8424de0875f513c1890))
* send a source exposure open while any of its findings is open ([edf2641](https://github.com/unified-systems-com/regscale-tap/commit/edf2641b30a7ec234512202bc1b6636c35b93ed9))

## [0.4.5](https://github.com/unified-systems-com/regscale-tap/compare/v0.4.4...v0.4.5) (2026-12-16)


### Bug Fixes

* accept computing_core 0.16 and fedramp_20x_vdr 0.5.14, on tap v0.8.0 ([b8af111](https://github.com/unified-systems-com/regscale-tap/commit/b8af11130945a689982eeaee80b8b430e28a9ad3))
* accept computing_core 0.16 and fedramp_20x_vdr 0.5.14, on tap v0.8.0 ([57ee4f4](https://github.com/unified-systems-com/regscale-tap/commit/57ee4f4f4f4512f84cb9adfca666578ad3305265))

## [0.4.4](https://github.com/unified-systems-com/regscale-tap/compare/v0.4.3...v0.4.4) (2026-12-13)


### Features

* a withdrawn finding is sent remediated, with its withdrawal time and reason ([2c2ca68](https://github.com/unified-systems-com/regscale-tap/commit/2c2ca68f6a2134ac62bdf42c0879fd26649fbf16))
* a withdrawn finding is sent remediated, with its withdrawal time and reason ([9d22228](https://github.com/unified-systems-com/regscale-tap/commit/9d222285c4655676ab24ba0c0b4ecdc07a98611d))


### Bug Fixes

* ci record pins compliance_core v0.9.7 ([082b6c9](https://github.com/unified-systems-com/regscale-tap/commit/082b6c90753956860abe2502187438644c495d15))

## [0.4.3](https://github.com/unified-systems-com/regscale-tap/compare/v0.4.2...v0.4.3) (2026-12-11)


### Bug Fixes

* accept computing_core 0.14.x; CI pins fedramp v0.5.7 and computing_core v0.14.1 ([10367ef](https://github.com/unified-systems-com/regscale-tap/commit/10367ef6cf85471d42c3949e34e5455067352ce4))
* accept computing_core 0.14.x; CI pins fedramp v0.5.7 and computing_core v0.14.1 ([ca88fab](https://github.com/unified-systems-com/regscale-tap/commit/ca88fab4f1bf3ed5eeaf2fbb3db6ef8c4e450547))

## [0.4.2](https://github.com/unified-systems-com/regscale-tap/compare/v0.4.1...v0.4.2) (2026-12-10)


### Bug Fixes

* title a host-owned exposure with its host ([678611d](https://github.com/unified-systems-com/regscale-tap/commit/678611ddafa401c95c83df0e7999e47082ca6b2f))
* title a host-owned exposure with its host ([4793307](https://github.com/unified-systems-com/regscale-tap/commit/4793307521537bb8b8ab2256ed86cee2aff877b7))

## [0.4.1](https://github.com/unified-systems-com/regscale-tap/compare/v0.4.0...v0.4.1) (2026-12-08)


### Bug Fixes

* raise the tap floor to v0.7.1; hold the CA bundle in memory (tap[#1760](https://github.com/unified-systems-com/regscale-tap/issues/1760)) ([53d0f2f](https://github.com/unified-systems-com/regscale-tap/commit/53d0f2fa8e92431a521b7c2479be3edfd12fd5a0))
* raise the tap floor to v0.7.1; hold the CA bundle in memory (tap[#1760](https://github.com/unified-systems-com/regscale-tap/issues/1760)) ([01c646c](https://github.com/unified-systems-com/regscale-tap/commit/01c646c6b5eef3e421887bb03d11bf91bef7a738)), refs [#20](https://github.com/unified-systems-com/regscale-tap/issues/20)

## [0.4.0](https://github.com/unified-systems-com/regscale-tap/compare/v0.3.1...v0.4.0) (2026-12-03)


### ⚠ BREAKING CHANGES

* report through core's run report; a delivery that stops short is a normal return

### Features

* report through core's run report; a delivery that stops short is a normal return ([2b66740](https://github.com/unified-systems-com/regscale-tap/commit/2b667400be6c7e005ddee6eaa8560dacb27da06f))


### Bug Fixes

* the destination scope key leaves out the tenant, which core masks as an envelope value ([b26ec2f](https://github.com/unified-systems-com/regscale-tap/commit/b26ec2fc43d16c3b2384d96f9b1c66900eadbae5))

## [0.3.1](https://github.com/unified-systems-com/regscale-tap/compare/v0.3.0...v0.3.1) (2026-11-30)


### Bug Fixes

* accept fedramp_20x_vdr v0.4 (range &gt;=0.4.0,&lt;0.5; CI record pinned to v0.4.0) ([c54f2e4](https://github.com/unified-systems-com/regscale-tap/commit/c54f2e48c3950c808b24b74550e28cab18e2c287))
* accept fedramp_20x_vdr v0.4 (range &gt;=0.4.0,&lt;0.5; CI record pinned to v0.4.0) ([44dd57f](https://github.com/unified-systems-com/regscale-tap/commit/44dd57fef309a3fa3ed5f91fa2b3d706ec156ffd))

## [0.3.0](https://github.com/unified-systems-com/regscale-tap/compare/v0.2.0...v0.3.0) (2026-11-29)


### ⚠ BREAKING CHANGES

* one Trust Center record per VDR exposure, with backed factors and a method's PAIN

### Features

* one Trust Center record per VDR exposure, with backed factors and a method's PAIN ([2ae86f1](https://github.com/unified-systems-com/regscale-tap/commit/2ae86f1d754965bd49a5e4928c34ab46b5df87a8))


### Bug Fixes

* a string profile id is identifier characters only, and the account identity is type-tagged (PR# 11 - regscale-tap review 1) ([8f1d073](https://github.com/unified-systems-com/regscale-tap/commit/8f1d073f7cb561a1407302c7accd623e60d3c90b))
* an exposure without its finding's key is not sent; narrow the profile id with isinstance (PR# 11 - regscale-tap review 2) ([e1a36d2](https://github.com/unified-systems-com/regscale-tap/commit/e1a36d2f189d2694c4eee3abcc68aeb7feb4ed2d))
* define the profile-id pattern before the function that uses it (SonarCloud S2259) ([23231c2](https://github.com/unified-systems-com/regscale-tap/commit/23231c27ed5ab64cb0212ebd2dc771cc24478c9e))
* keep the live string profile id; send unbacked factors as the worst case; the key is a fedramp.vdr.write tenant key ([fcf9983](https://github.com/unified-systems-com/regscale-tap/commit/fcf99831777b3212457ec4cbd7ac706a544f1fc3))
* pin the CI record to fedramp_20x_vdr v0.3.0 and computing_core v0.13.0, the releases the per-exposure read needs ([7095064](https://github.com/unified-systems-com/regscale-tap/commit/70950640f61447c7a68d445166cb7c31cdca99db))

## [0.2.0](https://github.com/unified-systems-com/regscale-tap/compare/v0.1.0...v0.2.0) (2026-11-29)


### Features

* **schema:** mark the envelope's non-secret fields for the log masker ([5523a9e](https://github.com/unified-systems-com/regscale-tap/commit/5523a9eea934b363619089138b7207f4d4a98f83))
* serve the fake Trust Center as a mock-up a configuration can rehearse a send against ([b5283e5](https://github.com/unified-systems-com/regscale-tap/commit/b5283e5cb1149ee84dc9f32a292f6a119cfe3d1e))
* the emitter self-test is one read-only profile call ([6e95a4b](https://github.com/unified-systems-com/regscale-tap/commit/6e95a4bd1928b019c4c85c074d721bc203a4e4a0))
* the Trust Center VDR emitter ([dd53cf3](https://github.com/unified-systems-com/regscale-tap/commit/dd53cf343e892d19746188e4e8d78dde93a8077d))
* the Trust Center VDR emitter, a rehearsal mock-up, and the tap 0.6.0 floor ([b00e8e8](https://github.com/unified-systems-com/regscale-tap/commit/b00e8e8bb6e354c13cac9feb469df50e9a87f4ed))


### Bug Fixes

* each Trust Center request is bounded by the deadline in wall-clock time; an incomplete ingest is recorded partial ([2accd9d](https://github.com/unified-systems-com/regscale-tap/commit/2accd9d8b8537c8138e3446a435ed655dbb0af2e))
* **emitter:** a publish is delivered only on the documented 201; the mock stages its state file with mkstemp (PR# 6 - regscale-tap review 4) ([613a23a](https://github.com/unified-systems-com/regscale-tap/commit/613a23a577dbc248b0037065a7a51d24495cdf2c))
* only an integer profile id is kept; the mock-up's state file is owner-only ([385b65e](https://github.com/unified-systems-com/regscale-tap/commit/385b65ec44b258aa4165f20d69f9a395f3691788))
* pin compliance_core v0.9.0 and computing_core v0.12.0, their 0.6.0 reset tags ([fd69cfb](https://github.com/unified-systems-com/regscale-tap/commit/fd69cfb225d218699d14d66e76d201c21d714913))
* pin fedramp_20x_vdr v0.2.0, its 0.6.0 reset tag, and re-declare the CI record's digest ([f5424a9](https://github.com/unified-systems-com/regscale-tap/commit/f5424a9745ba6da450ac77a09239b0f510eba291))
* require tap 0.6.0, the migration-reset floor ([245920f](https://github.com/unified-systems-com/regscale-tap/commit/245920f6f8691ac8858fd057363d6f312546d985))
* the client refuses plaintext off loopback, the identity names port and path, the read checks its scheme ([be0a23a](https://github.com/unified-systems-com/regscale-tap/commit/be0a23aeb0d3d582cf4719d0eac2d27f4bd3c828))
* the grid read names the spine entity_id and sends ISO 8601 first-seen times ([3fc1aef](https://github.com/unified-systems-com/regscale-tap/commit/3fc1aef0ca12fa095d88864807bf2e47ccb8d14e))


### Documentation

* DEADLINE is approved at 10 minutes for v0, re-measured on the field box ([a06f54a](https://github.com/unified-systems-com/regscale-tap/commit/a06f54a3c20e13a35bd78b340879c1dfbe0d396d))
* **spec:** Implemented where a test cites the criterion; nine criteria stay Proposed ([afb0770](https://github.com/unified-systems-com/regscale-tap/commit/afb07707306579146296bbbcd8c4609804efd778))


### Miscellaneous Chores

* release 0.2.0 ([95fbe5f](https://github.com/unified-systems-com/regscale-tap/commit/95fbe5fe1c390fbf9da5ed11cda3cb6b2c684efa))
