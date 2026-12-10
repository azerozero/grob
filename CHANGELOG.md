# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.36.131](https://github.com/azerozero/grob/compare/v0.36.130...v0.36.131) - 2026-12-10

### Fixed

- *(deps)* bump p521 to 0.14.1 for RUSTSEC-2026-0662 ([#697](https://github.com/azerozero/grob/pull/697))

### Other

- *(deps)* update github actions updates ([#683](https://github.com/azerozero/grob/pull/683))

## [0.36.130](https://github.com/azerozero/grob/compare/v0.36.129...v0.36.130) - 2026-12-09

### Fixed

- *(deps)* clear RustSec advisories (age 0.13, chrono → jiff) ([#691](https://github.com/azerozero/grob/pull/691))

### Other

- *(clippy)* fix lints from upcoming beta and nightly toolchains ([#693](https://github.com/azerozero/grob/pull/693))
- *(renovate)* hold axum-server on 0.8 until rustls-acme supports 0.9 ([#692](https://github.com/azerozero/grob/pull/692))
- *(deps)* update github actions updates ([#671](https://github.com/azerozero/grob/pull/671))
- *(deps)* update cargo patch updates ([#670](https://github.com/azerozero/grob/pull/670))
- *(deps)* update docker.io/grafana/otel-lgtm docker tag to v0.40.0 ([#668](https://github.com/azerozero/grob/pull/668))

## [0.36.129](https://github.com/azerozero/grob/compare/v0.36.128...v0.36.129) - 2026-10-28

### Fixed

- *(oauth)* clear refresh marker on connection failures ([#664](https://github.com/azerozero/grob/pull/664))
- *(deps)* clear RUSTSEC-2026-0385 and RUSTSEC-2026-0387 ([#665](https://github.com/azerozero/grob/pull/665))

### Other

- *(deps)* update cargo minor updates ([#661](https://github.com/azerozero/grob/pull/661))
- *(deps)* update docker.io/grafana/otel-lgtm docker tag to v0.38.1 ([#662](https://github.com/azerozero/grob/pull/662))
- *(deps)* update docker.io/curlimages/curl docker tag to v8.23.0 ([#649](https://github.com/azerozero/grob/pull/649))

## [0.36.128](https://github.com/azerozero/grob/compare/v0.36.127...v0.36.128) - 2026-10-22

### Fixed

- *(codex)* keep prompt_cache_key stable when the client marks the first message ([#656](https://github.com/azerozero/grob/pull/656))

## [0.36.127](https://github.com/azerozero/grob/compare/v0.36.126...v0.36.127) - 2026-10-22

### Fixed

- *(deps)* bump webpki crates for RUSTSEC-2026-0381/0382/0383 ([#654](https://github.com/azerozero/grob/pull/654))

## [0.36.126](https://github.com/azerozero/grob/compare/v0.36.125...v0.36.126) - 2026-10-16

### Fixed

- *(codex)* send strict=false on function tools translated for the Codex backend ([#646](https://github.com/azerozero/grob/pull/646))

## [0.36.125](https://github.com/azerozero/grob/compare/v0.36.124...v0.36.125) - 2026-10-14

### Added

- *(effort)* carry the client's effort level to Codex and Anthropic backends ([#644](https://github.com/azerozero/grob/pull/644))

### Other

- skip the no-commit-to-branch hook in the prek gate ([#641](https://github.com/azerozero/grob/pull/641))

## [0.36.124](https://github.com/azerozero/grob/compare/v0.36.123...v0.36.124) - 2026-10-14

### Fixed

- *(deps)* bump rustls to 0.23.46 for RUSTSEC-2026-0346..0349 ([#642](https://github.com/azerozero/grob/pull/642))

## [0.36.123](https://github.com/azerozero/grob/compare/v0.36.122...v0.36.123) - 2026-10-14

### Added

- *(pricing)* price the Claude 5 family and validate every configured model ([#634](https://github.com/azerozero/grob/pull/634))

## [0.36.122](https://github.com/azerozero/grob/compare/v0.36.121...v0.36.122) - 2026-10-14

### Fixed

- *(server)* read the axum State field explicitly in the credential status handler ([#638](https://github.com/azerozero/grob/pull/638))

### Other

- *(codeql)* scope analysis with a config file to stop recurring false positives ([#637](https://github.com/azerozero/grob/pull/637))

## [0.36.121](https://github.com/azerozero/grob/compare/v0.36.120...v0.36.121) - 2026-10-14

### Fixed

- *(providers)* send the Claude Code identity line on Anthropic OAuth requests ([#635](https://github.com/azerozero/grob/pull/635))

### Other

- *(deps)* update opentelemetry stack to v0.33.1 ([#633](https://github.com/azerozero/grob/pull/633))
- *(deps)* update cargo patch updates ([#632](https://github.com/azerozero/grob/pull/632))
- *(deps)* update cargo patch updates ([#630](https://github.com/azerozero/grob/pull/630))
- *(deps)* update cargo patch updates ([#628](https://github.com/azerozero/grob/pull/628))
- refuse local commits on main via prek hook ([#627](https://github.com/azerozero/grob/pull/627))

## [0.36.120](https://github.com/azerozero/grob/compare/v0.36.119...v0.36.120) - 2026-09-27

### Other

- compose GeminiProvider from ProviderBase and split the two oversized modules ([#625](https://github.com/azerozero/grob/pull/625))
- *(e2e)* rewrite audit journal tests against the real format and gate them in CI ([#624](https://github.com/azerozero/grob/pull/624))

## [0.36.119](https://github.com/azerozero/grob/compare/v0.36.118...v0.36.119) - 2026-09-27

### Fixed

- *(e2e)* restore streaming under output DLP and align auth tests with admin contract ([#622](https://github.com/azerozero/grob/pull/622))

## [0.36.118](https://github.com/azerozero/grob/compare/v0.36.117...v0.36.118) - 2026-09-27

### Fixed

- *(ci)* unblock container publication and validate every main run ([#619](https://github.com/azerozero/grob/pull/619))

### Other

- fix private intra-doc links, drop dead code and duplicate defaults ([#620](https://github.com/azerozero/grob/pull/620))

## [0.36.117](https://github.com/azerozero/grob/compare/v0.36.116...v0.36.117) - 2026-09-26

### Fixed

- *(security)* enforce stream guards and align runtime contracts ([#617](https://github.com/azerozero/grob/pull/617))

## [0.36.116](https://github.com/azerozero/grob/compare/v0.36.115...v0.36.116) - 2026-09-26

### Fixed

- *(credentials)* correct expiry, HTTP parsing and stale docs ([#613](https://github.com/azerozero/grob/pull/613))

### Other

- correct setup guides and validate examples in CI ([#616](https://github.com/azerozero/grob/pull/616))
- *(routing)* clarify optional supervisor improvement modes ([#615](https://github.com/azerozero/grob/pull/615))

## [0.36.115](https://github.com/azerozero/grob/compare/v0.36.114...v0.36.115) - 2026-09-26

### Added

- *(credentials)* harden injection and storage key custody ([#611](https://github.com/azerozero/grob/pull/611))

## [0.36.114](https://github.com/azerozero/grob/compare/v0.36.113...v0.36.114) - 2026-09-25

### Added

- add credential gateway with optional Vault recovery ([#609](https://github.com/azerozero/grob/pull/609))

### Other

- plan credential routing with optional Vault ([#608](https://github.com/azerozero/grob/pull/608))
- verify container crash recovery with persistent volumes ([#607](https://github.com/azerozero/grob/pull/607))
- qualify locked memory and VM crash recovery in CI ([#606](https://github.com/azerozero/grob/pull/606))

## [0.36.113](https://github.com/azerozero/grob/compare/v0.36.112...v0.36.113) - 2026-09-23

### Fixed

- *(security)* harden credential and streaming lifecycles ([#604](https://github.com/azerozero/grob/pull/604))

## [0.36.112](https://github.com/azerozero/grob/compare/v0.36.111...v0.36.112) - 2026-09-23

### Fixed

- unify runtime reloads and protect credential transport ([#602](https://github.com/azerozero/grob/pull/602))

## [0.36.111](https://github.com/azerozero/grob/compare/v0.36.110...v0.36.111) - 2026-09-23

### Fixed

- *(auth)* isolate agent access and support live credential replacement ([#600](https://github.com/azerozero/grob/pull/600))

### Other

- *(deps)* update Renovate to 44.109.1 ([#599](https://github.com/azerozero/grob/pull/599))
- *(deps)* update ghcr.io/renovatebot/renovate docker tag to v44.109.0 ([#598](https://github.com/azerozero/grob/pull/598))

## [0.36.110](https://github.com/azerozero/grob/compare/v0.36.109...v0.36.110) - 2026-09-23

### Fixed

- *(deps)* align OpenTelemetry 0.33 with its tracing bridge ([#596](https://github.com/azerozero/grob/pull/596))
- *(deps)* migrate Rust dependencies and container toolchains ([#592](https://github.com/azerozero/grob/pull/592))

### Other

- *(deps)* update GitHub Actions and package TLS certificates ([#593](https://github.com/azerozero/grob/pull/593))
- *(deps)* update ghcr.io/renovatebot/renovate docker tag to v44.108.2 ([#591](https://github.com/azerozero/grob/pull/591))
- *(deps)* update docker.io/library/nginx docker tag to v1.31 ([#590](https://github.com/azerozero/grob/pull/590))
- *(deps)* update docker.io/grafana/otel-lgtm docker tag to v0.33.1 ([#588](https://github.com/azerozero/grob/pull/588))
- *(deps)* update docker.io/library/alpine docker tag to v3.24 ([#589](https://github.com/azerozero/grob/pull/589))
- *(deps)* update docker.io/curlimages/curl docker tag to v8.22.0 ([#587](https://github.com/azerozero/grob/pull/587))

## [0.36.109](https://github.com/azerozero/grob/compare/v0.36.108...v0.36.109) - 2026-09-22

### Fixed

- *(security)* protect credential transport and Gemini API keys ([#585](https://github.com/azerozero/grob/pull/585))

### Other

- *(deps)* update cargo patch updates ([#583](https://github.com/azerozero/grob/pull/583))
- *(deps)* update github actions updates ([#584](https://github.com/azerozero/grob/pull/584))
- *(renovate)* run dependency updates with a dedicated GitHub App ([#581](https://github.com/azerozero/grob/pull/581))
- *(mutations)* correct outcome counts in PR summaries ([#580](https://github.com/azerozero/grob/pull/580))

## [0.36.108](https://github.com/azerozero/grob/compare/v0.36.107...v0.36.108) - 2026-09-22

### Fixed

- *(security)* patch rustls and repair dependency and mutation checks ([#578](https://github.com/azerozero/grob/pull/578))
- *(ci)* run mutation testing with --all-features ([#576](https://github.com/azerozero/grob/pull/576))

## [0.36.107](https://github.com/azerozero/grob/compare/v0.36.106...v0.36.107) - 2026-09-02

### Added

- *(config)* let the orchestrator declare the replica count via GROB_REPLICAS ([#568](https://github.com/azerozero/grob/pull/568))

## [0.36.106](https://github.com/azerozero/grob/compare/v0.36.105...v0.36.106) - 2026-09-02

### Fixed

- *(config)* stop rejecting a reload for a host the daemon rewrote itself ([#572](https://github.com/azerozero/grob/pull/572))

### Other

- *(dispatch)* kill the surviving agent_id and gate_media mutants ([#573](https://github.com/azerozero/grob/pull/573))

## [0.36.105](https://github.com/azerozero/grob/compare/v0.36.104...v0.36.105) - 2026-09-02

### Fixed

- *(budget)* apply the fleet share to policy budget overrides ([#569](https://github.com/azerozero/grob/pull/569))

## [0.36.104](https://github.com/azerozero/grob/compare/v0.36.103...v0.36.104) - 2026-09-02

### Added

- *(budget)* enforce a fleet-wide spend cap across replicas ([#566](https://github.com/azerozero/grob/pull/566))
- *(security)* enforce a fleet-wide rate limit without any coordination ([#565](https://github.com/azerozero/grob/pull/565))

## [0.36.103](https://github.com/azerozero/grob/compare/v0.36.102...v0.36.103) - 2026-09-02

### Added

- *(security)* rate limit by OIDC client, and run the limiter after auth ([#562](https://github.com/azerozero/grob/pull/562))

## [0.36.102](https://github.com/azerozero/grob/compare/v0.36.101...v0.36.102) - 2026-09-02

### Fixed

- *(storage)* fail closed when the spend journal cannot be trusted ([#552](https://github.com/azerozero/grob/pull/552))

## [0.36.101](https://github.com/azerozero/grob/compare/v0.36.100...v0.36.101) - 2026-09-02

### Fixed

- *(lint)* silence the async_trait double_must_use false positive ([#560](https://github.com/azerozero/grob/pull/560))

### Other

- fix the instructions that actively mislead their reader ([#547](https://github.com/azerozero/grob/pull/547))

## [0.36.100](https://github.com/azerozero/grob/compare/v0.36.99...v0.36.100) - 2026-09-01

### Added

- *(server)* stamp config and policy revisions for multi-replica consistency ([#555](https://github.com/azerozero/grob/pull/555))

## [0.36.99](https://github.com/azerozero/grob/compare/v0.36.98...v0.36.99) - 2026-09-01

### Fixed

- *(server)* do not fail startup when the metrics recorder is unavailable ([#556](https://github.com/azerozero/grob/pull/556))

### Other

- *(conformance)* gate agent-turn semantic fidelity per route ([#554](https://github.com/azerozero/grob/pull/554))

## [0.36.98](https://github.com/azerozero/grob/compare/v0.36.97...v0.36.98) - 2026-09-01

### Added

- *(errors)* expose upstream provider errors as structured JSON ([#489](https://github.com/azerozero/grob/pull/489))

### Fixed

- *(media)* satisfy the beta clippy chunks_exact_to_as_chunks lint ([#551](https://github.com/azerozero/grob/pull/551))

### Other

- *(adr)* document the fail-closed dependency contract (ADR-0030) ([#487](https://github.com/azerozero/grob/pull/487))

## [0.36.97](https://github.com/azerozero/grob/compare/v0.36.96...v0.36.97) - 2026-08-06

### Other

- drop single-impl traits, fix all 49 doc-link warnings, dedupe docs ([#544](https://github.com/azerozero/grob/pull/544))

## [0.36.96](https://github.com/azerozero/grob/compare/v0.36.95...v0.36.96) - 2026-08-06

### Other

- delete the dead trait mocks and four redundant docs ([#543](https://github.com/azerozero/grob/pull/543))
- *(compliance)* correct AI Act article numbers and scope NIS2 honestly ([#542](https://github.com/azerozero/grob/pull/542))
- *(agents)* guard the streaming attribution path ([#541](https://github.com/azerozero/grob/pull/541))
- *(agents)* record the request path and the mutation findings ([#540](https://github.com/azerozero/grob/pull/540))

## [0.36.95](https://github.com/azerozero/grob/compare/v0.36.94...v0.36.95) - 2026-08-05

### Other

- *(agents)* drop dead API and enforce the lineage invariant ([#538](https://github.com/azerozero/grob/pull/538))

## [0.36.94](https://github.com/azerozero/grob/compare/v0.36.93...v0.36.94) - 2026-08-05

### Added

- *(agents)* attribute request spend to the calling agent ([#537](https://github.com/azerozero/grob/pull/537))
- *(agents)* agent identity and spend attribution ([#535](https://github.com/azerozero/grob/pull/535))
- *(control)* media provenance namespace with a role split ([#533](https://github.com/azerozero/grob/pull/533))
- *(media)* opaque provenance handles and their registry ([#530](https://github.com/azerozero/grob/pull/530))

### Other

- *(design)* mark PR A1 delivered ([#536](https://github.com/azerozero/grob/pull/536))
- *(design)* split PR 7 and mark the RPC surface delivered ([#534](https://github.com/azerozero/grob/pull/534))
- *(design)* split PR 6 and mark the trace registry delivered ([#532](https://github.com/azerozero/grob/pull/532))
- *(design)* mark PR 5 delivered ([#529](https://github.com/azerozero/grob/pull/529))
- *(media)* cover the OCR success path in blocking mode ([#528](https://github.com/azerozero/grob/pull/528))

## [0.36.93](https://github.com/azerozero/grob/compare/v0.36.92...v0.36.93) - 2026-08-05

### Added

- *(media)* blocking inspection, fail-closed by default ([#526](https://github.com/azerozero/grob/pull/526))

### Other

- *(media)* guard against entry points losing their callers ([#525](https://github.com/azerozero/grob/pull/525))

## [0.36.92](https://github.com/azerozero/grob/compare/v0.36.91...v0.36.92) - 2026-08-05

### Added

- *(media)* connect OCR-to-DLP to the actual request path ([#523](https://github.com/azerozero/grob/pull/523))
- *(media)* reinject OCR text into the existing DLP engine ([#521](https://github.com/azerozero/grob/pull/521))
- *(media)* request-path entry point for out-of-band inspection ([#518](https://github.com/azerozero/grob/pull/518))

### Other

- *(design)* mark PR 4 delivered ([#522](https://github.com/azerozero/grob/pull/522))
- *(design)* mark PR 3b delivered ([#520](https://github.com/azerozero/grob/pull/520))

## [0.36.91](https://github.com/azerozero/grob/compare/v0.36.90...v0.36.91) - 2026-08-05

### Added

- *(media)* make the media configuration reachable from config.toml ([#516](https://github.com/azerozero/grob/pull/516))

## [0.36.90](https://github.com/azerozero/grob/compare/v0.36.89...v0.36.90) - 2026-08-05

### Added

- *(media)* make the reference sidecar actually perform OCR ([#514](https://github.com/azerozero/grob/pull/514))

## [0.36.89](https://github.com/azerozero/grob/compare/v0.36.88...v0.36.89) - 2026-08-05

### Added

- *(media)* stateless sidecar protocol for out-of-process capabilities ([#512](https://github.com/azerozero/grob/pull/512))

## [0.36.88](https://github.com/azerozero/grob/compare/v0.36.87...v0.36.88) - 2026-08-05

### Added

- enforce the 100% doc coverage invariant with a lint ([#510](https://github.com/azerozero/grob/pull/510))

### Other

- *(media)* record mutation coverage in the slice charter ([#509](https://github.com/azerozero/grob/pull/509))
- *(media)* close the mutation gap on perceptual hashing ([#508](https://github.com/azerozero/grob/pull/508))
- *(media)* close the mutation gap on the decode safety boundary ([#507](https://github.com/azerozero/grob/pull/507))
- *(design)* mark PR 3 delivered and record the mutation-testing lesson ([#506](https://github.com/azerozero/grob/pull/506))
- *(media)* kill 20 surviving mutants in the scan detectors ([#505](https://github.com/azerozero/grob/pull/505))

## [0.36.87](https://github.com/azerozero/grob/compare/v0.36.86...v0.36.87) - 2026-08-04

### Added

- *(media)* cheap detectors for metadata leaks and appended payloads ([#504](https://github.com/azerozero/grob/pull/504))
- *(media)* bounded decode, perceptual hashing, and observation journal ([#501](https://github.com/azerozero/grob/pull/501))

### Other

- *(design)* track delivery status in the media and agents plan ([#502](https://github.com/azerozero/grob/pull/502))

## [0.36.86](https://github.com/azerozero/grob/compare/v0.36.85...v0.36.86) - 2026-08-04

### Fixed

- *(policies)* enforce decision token expiry and audience ([#500](https://github.com/azerozero/grob/pull/500))
- harden critical architecture boundaries ([#493](https://github.com/azerozero/grob/pull/493))

### Other

- *(design)* validate the OCR-to-DLP hypothesis against the real engine ([#499](https://github.com/azerozero/grob/pull/499))
- *(design)* measure L2 watermark robustness, correct layer table ([#498](https://github.com/azerozero/grob/pull/498))
- *(design)* measure TrustMark cost and pHash robustness contract ([#497](https://github.com/azerozero/grob/pull/497))
- *(design)* correct c2pa cost with real measurements, reorder media plan ([#496](https://github.com/azerozero/grob/pull/496))
- *(design)* image/video DLP, content provenance, and agent control plane ([#495](https://github.com/azerozero/grob/pull/495))
- *(reference)* add the protocol fidelity matrix ([#490](https://github.com/azerozero/grob/pull/490))

## [0.36.85](https://github.com/azerozero/grob/compare/v0.36.84...v0.36.85) - 2026-07-28

### Fixed

- *(openai)* preserve tool-result images on the Responses (Codex) path ([#488](https://github.com/azerozero/grob/pull/488))

### Other

- *(docs)* exclude flaky istio.io from lychee link check ([#483](https://github.com/azerozero/grob/pull/483))

## [0.36.84](https://github.com/azerozero/grob/compare/v0.36.83...v0.36.84) - 2026-07-27

### Fixed

- *(cli)* make grob stop recognise its daemon on macOS ([#481](https://github.com/azerozero/grob/pull/481))

### Other

- switch merge policy to squash-only for reliable release-plz ([#480](https://github.com/azerozero/grob/pull/480))
- *(release-plz)* allow manual workflow_dispatch

## [0.36.83](https://github.com/azerozero/grob/compare/v0.36.82...v0.36.83) - 2026-07-26

### Added

- *(openai)* forward image blocks on the Responses (Codex) path

## [0.36.82](https://github.com/azerozero/grob/compare/v0.36.81...v0.36.82) - 2026-07-26

### Other

- *(auth)* remove the at_default_path token-store footgun

## [0.36.81](https://github.com/azerozero/grob/compare/v0.36.80...v0.36.81) - 2026-07-26

### Fixed

- *(status)* read OAuth tokens from the encrypted store in status + setup

## [0.36.80](https://github.com/azerozero/grob/compare/v0.36.79...v0.36.80) - 2026-07-25

### Fixed

- *(validate)* read OAuth tokens from the encrypted store, not legacy JSON

### Other

- *(routing)* kill 16 surviving mutants in the complexity classifier
- run the local prek gate in CI instead of restating it

## [0.36.79](https://github.com/azerozero/grob/compare/v0.36.78...v0.36.79) - 2026-07-24

### Added

- *(openai)* replay encrypted reasoning across Codex turns

### Other

- repoint two rotted external links
- untrack the local debug config that reached main in #410

## [0.36.78](https://github.com/azerozero/grob/compare/v0.36.77...v0.36.78) - 2026-07-24

### Fixed

- *(deps)* bump age to 0.12 to drop the unmaintained proc-macro-error2
- *(deps)* bump the OpenTelemetry stack to 0.32 for GHSA-w9wp-h8wv-79jx

### Other

- Merge pull request #460 from azerozero/chore/otel-0-32
- *(security)* drop advisory ignores no longer matching any crate

## [0.36.77](https://github.com/azerozero/grob/compare/v0.36.76...v0.36.77) - 2026-07-24

### Fixed

- *(deps)* bump crossbeam-epoch to 0.9.20 for RUSTSEC-2026-0204
- *(security)* take the audit batch buffer instead of draining it

## [0.36.76](https://github.com/azerozero/grob/compare/v0.36.75...v0.36.76) - 2026-07-02

### Fixed

- *(deps)* bump anyhow 1.0.103 and quinn-proto 0.11.15 for RUSTSEC advisories

### Other

- *(readme)* soften absolute claims and de-recycle benchmark headline
- *(licensing)* replace indicative pricing grid with contact
- split classify mutation shard
- *(license)* relicense core to Apache-2.0
- tighten demo gif crop
- crop readme demo gif
- add demo gif to readme
- add local demo to readme
- polish demo visuals and governance copy

## [0.36.75](https://github.com/azerozero/grob/compare/v0.36.74...v0.36.75) - 2026-06-16

### Fixed

- preserve context warnings on direct lookup

### Other

- sync body limit explanation
- clarify launch positioning and context errors

## [0.36.74](https://github.com/azerozero/grob/compare/v0.36.73...v0.36.74) - 2026-06-15

### Added

- *(api)* add context-window compact guard

### Other

- *(demo)* wire governance dashboards

## [0.36.73](https://github.com/azerozero/grob/compare/v0.36.72...v0.36.73) - 2026-06-15

### Added

- *(audit)* add OpenTelemetry trace_id/span_id to audit entries

### Other

- *(demo)* emit a Loki level so audit logs stop showing detected_level=unknown
- *(demo)* make governance table fit narrow viewports in alert state
- *(demo)* fix horizontal scrollbar on the governance table
- *(demo)* polish governance + live-block UI (ui-ux-pro-max pass)
- *(demo)* add RSSI / agent-governance showcase kit

## [0.36.72](https://github.com/azerozero/grob/compare/v0.36.71...v0.36.72) - 2026-06-14

### Added

- *(audit)* classify caviardages as C1/C2 in the audit log

### Other

- *(licensing)* fix AGPL framing, add edition matrix and §13 wording
- *(adr)* add ADR-0028 open-core boundary (AGPL core vs commercial)

## [0.36.71](https://github.com/azerozero/grob/compare/v0.36.70...v0.36.71) - 2026-06-14

### Fixed

- *(dlp)* apply DLP redaction to the Responses passthrough path

## [0.36.70](https://github.com/azerozero/grob/compare/v0.36.69...v0.36.70) - 2026-06-14

### Added

- *(translation)* preserve prompt caching across Codex/Claude × OpenAI/Anthropic

### Fixed

- *(translation)* enforce store=false and stream on the Responses passthrough

### Other

- gitignore the local grob-chatgpt.toml config
- *(examples)* trim the codex OAuth example to the essentials
- *(dispatch)* kill three surviving mutants on main

## [0.36.69](https://github.com/azerozero/grob/compare/v0.36.68...v0.36.69) - 2026-06-12

### Fixed

- *(openai)* codex streaming arg routing + SSE/routing/cache fixes + cli-cycle quality pass + cache-read pricing & tier-model validation ([#410](https://github.com/azerozero/grob/pull/410))

## [0.36.68](https://github.com/azerozero/grob/compare/v0.36.67...v0.36.68) - 2026-06-12

### Added

- *(auth)* adopt OAuth credentials from co-installed CLIs

### Fixed

- *(deny)* sync advisory ignores with main
- *(auth)* gate the Claude keychain helpers to macOS

## [0.36.67](https://github.com/azerozero/grob/compare/v0.36.66...v0.36.67) - 2026-06-04

### Fixed

- *(openai)* preserve codex streams through grob

### Other

- exclude flaky public.cyber.mil link from lychee check
- don't block Required checks / test gate on cancelled jobs

## [0.36.66](https://github.com/azerozero/grob/compare/v0.36.65...v0.36.66) - 2026-06-02

### Fixed

- *(auth)* offer codex oauth during exec preflight

### Other

- Merge pull request #402 from azerozero/fix/exec-tool-credentials

## [0.36.65](https://github.com/azerozero/grob/compare/v0.36.64...v0.36.65) - 2026-06-02

### Added

- *(routing)* add endpoint inventory adapter

### Fixed

- converge routing and operational guardrails

## [0.36.64](https://github.com/azerozero/grob/compare/v0.36.63...v0.36.64) - 2026-06-02

### Added

- *(tracing)* capture tool_use and thinking in streaming traces

## [0.36.63](https://github.com/azerozero/grob/compare/v0.36.62...v0.36.63) - 2026-06-02

### Added

- *(tracing)* trace streaming responses to the JSONL file

## [0.36.62](https://github.com/azerozero/grob/compare/v0.36.61...v0.36.62) - 2026-06-01

### Added

- *(openai)* match the Codex CLI request fingerprint on the OAuth path

## [0.36.61](https://github.com/azerozero/grob/compare/v0.36.60...v0.36.61) - 2026-06-01

### Added

- *(openai)* make Codex priority models and reasoning effort configurable
- *(security)* disable rate limit, body size, and tool-spike caps by default

### Other

- *(security)* update integration assertions for off-by-default limits
- *(examples)* default the Codex example to the priority (1.5x) tier

## [0.36.60](https://github.com/azerozero/grob/compare/v0.36.59...v0.36.60) - 2026-06-01

### Fixed

- *(openai)* apply Codex priority tier only to models that support it

## [0.36.59](https://github.com/azerozero/grob/compare/v0.36.58...v0.36.59) - 2026-05-31

### Fixed

- *(responses-compat)* emit a spec-compliant Responses SSE stream

## [0.36.58](https://github.com/azerozero/grob/compare/v0.36.57...v0.36.58) - 2026-05-31

### Added

- *(server)* log inbound Codex Responses request shape

## [0.36.57](https://github.com/azerozero/grob/compare/v0.36.56...v0.36.57) - 2026-05-31

### Added

- *(openai)* forward Codex service_tier (priority = faster handling)

## [0.36.56](https://github.com/azerozero/grob/compare/v0.36.55...v0.36.56) - 2026-05-31

### Fixed

- *(dispatch)* surface the real upstream error instead of masking it

## [0.36.55](https://github.com/azerozero/grob/compare/v0.36.54...v0.36.55) - 2026-05-31

### Fixed

- *(openai)* pass forced Codex effort through; fix auto-map for adaptive thinking

## [0.36.54](https://github.com/azerozero/grob/compare/v0.36.53...v0.36.54) - 2026-05-31

### Added

- *(openai)* control Codex reasoning effort (auto-map + config override)
- *(openai)* make ChatGPT Codex tool-calling work end-to-end

### Other

- *(openai)* update Codex tools contract pin to expect forwarded tools

## [0.36.53](https://github.com/azerozero/grob/compare/v0.36.52...v0.36.53) - 2026-05-31

### Fixed

- *(security)* raise tool-spike defaults for agentic clients

## [0.36.52](https://github.com/azerozero/grob/compare/v0.36.51...v0.36.52) - 2026-05-31

### Fixed

- *(cli)* pass --config before the start subcommand when daemonizing

### Other

- ignore local personal grob config (grob-openai.toml)

## [0.36.51](https://github.com/azerozero/grob/compare/v0.36.50...v0.36.51) - 2026-05-30

### Fixed

- *(openai)* stream ChatGPT Codex (OAuth) via the Responses API
- *(openai)* parse Codex responses from output_item.done events

### Other

- *(examples)* add ChatGPT Codex OAuth config example
- *(mutants)* exclude the `delete !` mutant in build_encrypted_content

## [0.36.50](https://github.com/azerozero/grob/compare/v0.36.49...v0.36.50) - 2026-05-28

### Fixed

- *(reload)* don't gate config reload on live provider health

## [0.36.49](https://github.com/azerozero/grob/compare/v0.36.48...v0.36.49) - 2026-05-28

### Other

- *(storage)* split GrobStore into per-concern submodules
- fix residual shellcheck warnings the gate surfaced
- add shellcheck gate, fix SC2168, drop empty scaffolds

## [0.36.48](https://github.com/azerozero/grob/compare/v0.36.47...v0.36.48) - 2026-05-28

### Other

- break features↔models & auth↔providers cycles, split two god functions
- fix claude-code-router fork leftovers
- Merge pull request #350 from azerozero/revive/dispatch-retry-reload
- Merge pull request #351 from azerozero/revive/tool-spike-anomaly

## [0.36.47](https://github.com/azerozero/grob/compare/v0.36.46...v0.36.47) - 2026-05-27

### Added

- *(oauth)* retry adjacent ports when OAuth callback port is busy

### Other

- use values()/values_mut() to satisfy clippy::for_kv_map
- Merge pull request #347 from azerozero/fix/fanout-budget-enforcement

## [0.36.46](https://github.com/azerozero/grob/compare/v0.36.45...v0.36.46) - 2026-05-25

### Added

- *(pricing)* spend accounting for streaming responses with estimate fallback

### Other

- *(pricing)* bill streaming output estimate without a throwaway alloc

## [0.36.45](https://github.com/azerozero/grob/compare/v0.36.44...v0.36.45) - 2026-05-25

### Added

- *(pricing)* local token estimate fallback for estimate mode

## [0.36.44](https://github.com/azerozero/grob/compare/v0.36.43...v0.36.44) - 2026-05-25

### Fixed

- *(startup)* never block the bind on network I/O; log detached daemons

## [0.36.43](https://github.com/azerozero/grob/compare/v0.36.42...v0.36.43) - 2026-05-15

### Added

- *(security)* per-tenant isolation for spend, secrets, strict mode

## [0.36.42](https://github.com/azerozero/grob/compare/v0.36.41...v0.36.42) - 2026-04-28

### Fixed

- *(providers)* tool-use translation correctness (3 audit bugs)

### Other

- *(translation)* table-driven tests for Anthropic <-> OpenAI <-> Responses translation ([#334](https://github.com/azerozero/grob/pull/334))
- *(security)* multi-tenant isolation integration tests ([#326](https://github.com/azerozero/grob/pull/326))
- *(providers)* document Z.ai/GLM dual-endpoint model, no glm.rs needed

### Lifecycle roadmap (no code yet — design only)

- ADR-0008 promoted from `proposed` to `accepted` (2026-04-28). Unblocks chantiers A-1 (ControlEngine) and A-2 (CLI thin).

### Documentation

- **ADR hygiene** — corrected zombie statuses on previously-`done` ADRs whose
  implementations are deferred. ADR-0013 (storage refactor on atomic files +
  JSONL) and ADR-0015 (indirect prompt injection coverage) revert from `done`
  to `accepted`; both designs remain final and binding, but no production
  code matches them yet (redb persistence still active in v0.36.x; A-6 output
  scan deferred). Status notes inline in each ADR record the correction.
- **ADR-0023 (proposed)** — Preset Naming and Composition Strategy. Formalises
  the existing five-preset catalogue with a `[meta] tier` taxonomy
  (`base`, `audience-specific`, `experimental`), the kebab-case naming
  convention, and the rule that presets do not nest (compliance overlays are
  a separate `kind = "overlay"` concept). No code changes yet — proposal only.
- **ADR-0024 (proposed)** — Preset-as-Compliance-Template. Treats compliance
  presets as packaged decisions bundling routing topology, policy choices,
  ADR-0022 `[endpoints.compliance]` metadata, and `[meta] compliance_reviewed`
  attestation. Documents customer-extension overlays (tighten only, never
  loosen) and the certification-renewal lifecycle. No code changes yet —
  proposal only.
- **ADR-0025 (proposed)** — RPC Mutation Transactionality and In-Flight
  Visibility. Pins down semantics for `config/set`, `pledge/set`, `tools/*`,
  `policy/*` RPC mutations: in-flight requests see pre-mutation snapshots,
  persistence is atomic with the in-memory swap, per-namespace mutex permits
  parallel writes across namespaces, every mutation emits an
  `AuditEvent::RpcMutation` with `before_hash` / `after_hash`. No code
  changes yet — proposal only; resolves the open question on issue #228.
- **ADR-0026 (proposed)** — Model Name Canonicalization Policy. Records the
  fixed rule set landed in PR #307 (lowercase, strip `-latest`, strip 8-digit
  date suffix, dot-to-dash version on a known prefix gate, Anthropic
  family-version reorder), the idempotence guarantee, the operator escape
  hatches (per-endpoint `actual_model` mapping or table patch), and the
  2-minor-release deprecation window for renamed models. No code changes
  yet — formalises the existing implementation.

## [0.36.41](https://github.com/azerozero/grob/compare/v0.36.40...v0.36.41) - 2026-04-28

### Added

- *(secrets)* add `grob secrets test` subcommand
- *(presets)* add 'eu' preset (strict EU sovereign routing)
- *(presets)* add 'optimal' preset (multi-provider speed-first routing)

### Fixed

- *(preset)* auto-discover builtins via include_dir, fix broken main
- *(presets)* drop signup-bonus providers from ultra-cheap
- *(presets)* drop MiniMax from ultra-cheap (avoid trial deadline)

### Other

- *(preset)* fix test_apply_preset_to_temp_config to use ultra-cheap
- *(presets)* add Z.ai GLM, MiniMax, Mercury, DeepSeek direct
- *(presets)* max ultra-cheap free tiers + correct rate limits
- *(presets)* optimize ultra-cheap with Grok + R1 + V4 Flash
- *(presets)* consolidate to 5 presets with clear positioning
- *(presets)* split eu into eu-eco/pro/max, drop xAI Grok

### Routing roadmap (no code yet — design only)

- **ADR-0018 promoted to `accepted`** (was `proposed` since 2026-04-17). Triggered by re-evaluation against two concrete user audiences: time-sensitive trading bots and security-prevails customers (defense, banks, OIV).
- ADR-0019 — EMA stigmergy: opt-in adaptive endpoint health scoring; transparent to clients, fully observable. **All defaults configurable** in `[router.ema]`; default flip from `static` to `ema` is itself a config-schema default change, never silent.
- ADR-0020 — Hedged requests: opt-in tail-latency reduction via speculative duplication; per-slot config. Adds `compliance_isolation` flag for security audiences (hedging restricted to endpoints sharing trust zone, jurisdiction, and meeting data-classification floor — fail-closed if either endpoint omits the compliance block). **Cancellation cost behavior is operator-declared** in `[hedge.providers.<name>]` after empirical verification; binary ships no speculative knowledge.
- ADR-0022 — `[[endpoints]]` + `[[policies]]` schema rebuild. **10-version auto-migration window** (~12-18 calendar months) with deprecation warnings starting at the announcement release; legacy parser removed at the 10th minor release after announcement. New optional `[endpoints.compliance]` block with 6 structured fields (`trust_zone`, `jurisdiction`, `data_classification`, `certifications`, `provider_risk_score`, `sub_processors`). **Everything is operator-tunable** via config: `data_classification` levels, `required_fields` for strict-mode lint, policy precedence (`priority = N` opt-in), `trust_zone` taxonomy. Industry-naming guidance documented (AWS regions, SecNumCloud, FedRAMP, EU AI Act tiers) but not enforced.

ADR-0021 (Thompson sampling) was rejected before drafting: probabilistic
exploration is incompatible with both trading audit trails and security-prevails
predictability requirements.

ADRs 0019, 0020, 0022 land here as `status: proposed`. None ship code in this
release. A separate `status: accepted` promotion PR gates each implementation.

## [0.36.40](https://github.com/azerozero/grob/compare/v0.36.39...v0.36.40) - 2026-04-26

### Fixed

- *(routing)* auto-map respects explicit [[models]] entries

## [0.36.39](https://github.com/azerozero/grob/compare/v0.36.38...v0.36.39) - 2026-04-26

### Other

- *(registry)* require SecretBackend on from_configs_with_models

## [0.36.38](https://github.com/azerozero/grob/compare/v0.36.37...v0.36.38) - 2026-04-26

### Added

- *(rpc)* impl tools/enable + tools/disable with in-memory mutation ([#228](https://github.com/azerozero/grob/pull/228))

## [0.36.37](https://github.com/azerozero/grob/compare/v0.36.36...v0.36.37) - 2026-04-26

### Fixed

- *(connect)* trigger OAuth browser flow directly from grob connect

## [0.36.36](https://github.com/azerozero/grob/compare/v0.36.35...v0.36.36) - 2026-04-26

### Fixed

- *(validate)* resolve secret: and $ENV placeholders before testing providers

## [0.36.35](https://github.com/azerozero/grob/compare/v0.36.34...v0.36.35) - 2026-04-26

### Other

- *(infra,ci)* pin container images and guard against version drift
- SDK examples, freshness fixes, and orphan-page links
- *(slices)* per-slice README charters and slice manifest
- *(mcp)* split mcp_handlers.rs into per-domain modules

## [0.36.34](https://github.com/azerozero/grob/compare/v0.36.33...v0.36.34) - 2026-04-25

### Added

- *(secrets)* AES-GCM encrypted upstream api_keys + grob secrets CLI

### Fixed

- *(profiles)* rename silently-ignored fields + wire Phase P in full-opti-v5

## [0.36.33](https://github.com/azerozero/grob/compare/v0.36.32...v0.36.33) - 2026-04-25

### Fixed

- *(cache)* make simhash hamming threshold configurable via TOML (T-P4-fix)

### Other

- Merge pull request #272 from azerozero/feat/grob-autotune
- *(how-to)* document grob_hint, classifier tuning, and simhash cache (Phase P)
- *(docs,ci)* point install script to raw GitHub + add lychee pre-commit hook
- fix 12 broken internal links (relative-path drift)
- *(docs-lint)* accept 303 See Other in lychee link checker

## [0.36.32](https://github.com/azerozero/grob/compare/v0.36.31...v0.36.32) - 2026-04-25

### Fixed

- *(ci,openai)* relocate codex_instructions to provider dir + drop lychee --exclude-mail

### Other

- *(deps)* bump rustls-webpki 0.103.12 -> 0.103.13 (RUSTSEC-2026-0104)
- *(docs,tier0)* hygiene structurelle — ADR 0007 + codex move + CONTRIBUTING + SECURITY + RTM (#36 #37 #38 #39) ([#259](https://github.com/azerozero/grob/pull/259))
- *(traits)* # Examples on 3 core public traits ([#28](https://github.com/azerozero/grob/pull/28)) ([#258](https://github.com/azerozero/grob/pull/258))
- cli.md missing flags + prose lint jobs (#13 #27) ([#257](https://github.com/azerozero/grob/pull/257))
- *(deploy)* switch grob.container to Type=exec ([#20](https://github.com/azerozero/grob/pull/20)) ([#256](https://github.com/azerozero/grob/pull/256))

## [0.36.31](https://github.com/azerozero/grob/compare/v0.36.30...v0.36.31) - 2026-04-21

### Added

- *(wizard)* --edit tools/endpoints sections ([#26](https://github.com/azerozero/grob/pull/26)) ([#255](https://github.com/azerozero/grob/pull/255))
- *(wizard)* skip credential prompt when env var present ([#24](https://github.com/azerozero/grob/pull/24)) ([#254](https://github.com/azerozero/grob/pull/254))
- *(doctor)* actionable fix hints on each check ([#23](https://github.com/azerozero/grob/pull/23)) ([#252](https://github.com/azerozero/grob/pull/252))
- *(wizard)* schema drift auto-migration prompt ([#25](https://github.com/azerozero/grob/pull/25)) ([#251](https://github.com/azerozero/grob/pull/251))
- *(mcp)* wizard config/doctor MCP surface per ADR-0011 ([#21](https://github.com/azerozero/grob/pull/21)) ([#249](https://github.com/azerozero/grob/pull/249))
- *(wizard)* headless OAuth device-code RFC 8628 ([#22](https://github.com/azerozero/grob/pull/22)) ([#248](https://github.com/azerozero/grob/pull/248))

### Other

- non-tautological doc summaries across 5 domains ([#29](https://github.com/azerozero/grob/pull/29)) ([#250](https://github.com/azerozero/grob/pull/250))

## [0.36.30](https://github.com/azerozero/grob/compare/v0.36.29...v0.36.30) - 2026-04-21

### Fixed

- *(dispatch,router)* wire grob_hint + doc drift (#5 #6 #14) ([#245](https://github.com/azerozero/grob/pull/245))

## [0.36.29](https://github.com/azerozero/grob/compare/v0.36.28...v0.36.29) - 2026-04-21

### Other

- *(dlp)* split pii.rs into cards/iban/bic (T-SP-4 #10) ([#243](https://github.com/azerozero/grob/pull/243))

## [0.36.28](https://github.com/azerozero/grob/compare/v0.36.27...v0.36.28) - 2026-04-21

### Other

- *(cli-config)* split cli/config.rs 1080 LOC en 10 sous-modules ([#11](https://github.com/azerozero/grob/pull/11)) ([#241](https://github.com/azerozero/grob/pull/241))

## [0.36.27](https://github.com/azerozero/grob/compare/v0.36.26...v0.36.27) - 2026-04-21

### Other

- *(dispatch)* cargo fmt on resolver/retry/provider_loop imports
- *(dispatch)* split provider_loop 808 LoC into resolver + retry + orchestration (T-SP-3 #9)
- *(nightly)* skip jemalloc + unix-signals features on Windows

## [0.36.26](https://github.com/azerozero/grob/compare/v0.36.25...v0.36.26) - 2026-04-20

### Other

- *(commands)* split setup.rs 1877 LoC into setup/ submodules (T-SP-2 #8)

## [0.36.25](https://github.com/azerozero/grob/compare/v0.36.24...v0.36.25) - 2026-04-20

### Other

- *(cli)* move AppConfig to models::config to break mega-SCC (T-SP-1 #7)

## [0.36.24](https://github.com/azerozero/grob/compare/v0.36.23...v0.36.24) - 2026-04-20

### Other

- *(structure)* migrate root modules + fuse router into routing/classify (T-VS #12 #35)

## [0.36.23](https://github.com/azerozero/grob/compare/v0.36.22...v0.36.23) - 2026-04-20

### Fixed

- *(infra)* corriger 5 regressions Tier 3 Containerfile + deploy

### Other

- *(features)* supprimer log_backend orphelin (1469 LOC)

## [0.36.22](https://github.com/azerozero/grob/compare/v0.36.21...v0.36.22) - 2026-04-19

### Added

- *(routing)* active health checks Caddy-style (RE-1b)

## [0.36.21](https://github.com/azerozero/grob/compare/v0.36.20...v0.36.21) - 2026-04-18

### Fixed

- *(init)* silence unused state sur --no-default-features
- *(logs)* classifier validation par HTTP code
- *(init)* supprimer la validation dupliquee au startup

### Other

- Merge pull request #217 from azerozero/fix/smart-validation-logs

## [0.36.20](https://github.com/azerozero/grob/compare/v0.36.19...v0.36.20) - 2026-04-18

### Fixed

- *(routing)* resoudre actual_model via [[models]] dans branche tiers

### Other

- *(adr)* proposer 0018 nature-inspired routing

## [0.36.19](https://github.com/azerozero/grob/compare/v0.36.18...v0.36.19) - 2026-04-15

### Fixed

- *(deps)* mettre a jour rustls-webpki 0.103.11 → 0.103.12
- *(ci)* ajouter paths-ignore a CodeQL pour eviter la boucle de rebase docs PRs

## [0.36.18](https://github.com/azerozero/grob/compare/v0.36.17...v0.36.18) - 2026-04-15

### Added

- *(tracing)* chiffrer les traces JSONL avec AES-256-GCM + grob logs decrypt

## [0.36.17](https://github.com/azerozero/grob/compare/v0.36.16...v0.36.17) - 2026-04-14

### Added

- *(config)* exposer ScoringConfig en TOML via la section [classifier]

## [0.36.16](https://github.com/azerozero/grob/compare/v0.36.15...v0.36.16) - 2026-04-14

### Added

- *(router)* ajouter le match declaratif [tiers.match] pour le routing par complexite

### Other

- migrate from Git Flow (develop+main) to GitHub Flow (main only) ([#198](https://github.com/azerozero/grob/pull/198))

## [0.36.15](https://github.com/azerozero/grob/compare/v0.36.14...v0.36.15) - 2026-04-14

### Fixed

- *(ci)* absorber main dans develop apres chaque sync-main

### Other

- *(dlp)* kill mutation survivor in IndirectInjectionBlocked Display

## [0.36.14](https://github.com/azerozero/grob/compare/v0.36.13...v0.36.14) - 2026-04-14

### Fixed

- *(ci)* ajouter retry aux installations curl dans le pipeline
- *(shell)* gater les couleurs ANSI sur TTY et NO_COLOR
- *(shell)* supprimer le chemin hardcode et renforcer build.sh
- *(security)* passer SARIF_FILE par variable d'env dans codeql-check.sh

### Other

- *(control)* deplacer Role dans le control engine

## [0.36.13](https://github.com/azerozero/grob/compare/v0.36.12...v0.36.13) - 2026-04-13

### Fixed

- *(ci)* auto-cleanup des sync-main PRs obsoletes et resolution de conflits

### Other

- absorber l'historique main dans develop
- *(adr)* marquer ADR-0013 et ADR-0015 done apres Phase A

## [0.36.12](https://github.com/azerozero/grob/compare/v0.36.11...v0.36.12) - 2026-04-13

### Added

- *(mcp)* exposer les namespaces control via MCP tools + pledge CLI ([#179](https://github.com/azerozero/grob/pull/179))
- *(cli)* migrer les commandes CLI vers le client RPC thin ([#178](https://github.com/azerozero/grob/pull/178))

### Other

- *(storage)* remplacer redb par fichiers atomiques + journal append-only (ADR-0013) ([#180](https://github.com/azerozero/grob/pull/180))

## [0.36.11](https://github.com/azerozero/grob/compare/v0.36.10...v0.36.11) - 2026-04-13

### Added

- *(dlp)* ajouter la detection d'injection indirecte dans les responses et tool_result ([#175](https://github.com/azerozero/grob/pull/175))
- *(control)* implementer le moteur ControlEngine generique ([#174](https://github.com/azerozero/grob/pull/174))
- *(hit)* implementer le scoring de risque parametrable ([#173](https://github.com/azerozero/grob/pull/173))

## [0.36.10](https://github.com/azerozero/grob/compare/v0.36.9...v0.36.10) - 2026-04-12

### Fixed

- *(security)* resoudre les alertes CodeQL #64 et Semgrep #56
- *(ci)* supprimer paths-ignore sur pull_request pour debloquer les PRs docs-only

### Other

- *(readme)* synchroniser le README avec l'etat v0.36.9
- corriger 7 lints clippy nightly (collapsible_match, sort_by_key, checked_div)
- *(router)* lier classify.rs au guide auto-tune routing
- corriger le formatage de lib.rs
- declencher pipeline CI complet pour PR docs-only
- *(how-to)* ajouter le guide auto-tune routing via trace et MCP

## [0.36.9](https://github.com/azerozero/grob/compare/v0.36.8...v0.36.9) - 2026-04-11

### Added

- *(router)* ajouter la config declarative des tiers de complexite

## [0.36.8](https://github.com/azerozero/grob/compare/v0.36.7...v0.36.8) - 2026-04-11

### Added

- *(wizard)* polir le wizard setup pour atteindre le score audit 85+

## [0.36.7](https://github.com/azerozero/grob/compare/v0.36.6...v0.36.7) - 2026-04-11

### Added

- *(router)* ajouter le scoring heuristique de complexite

### Fixed

- *(ci)* ajouter RUSTSEC-2026-0097 a audit.toml ([#153](https://github.com/azerozero/grob/pull/153))

### Other

- *(ci)* documenter la dépendance ruleset → Required checks ([#154](https://github.com/azerozero/grob/pull/154))

## [0.36.6](https://github.com/azerozero/grob/compare/v0.36.5...v0.36.6) - 2026-04-11

### Added

- *(setup)* ajouter support custom endpoint OpenAI/Anthropic-compatible

### Fixed

- *(ci)* add RUSTSEC-2026-0097 exception and fix gitleaks force-push

### Other

- *(dlp,router)* ajouter proptests pour robustesse DLP et router

## [0.36.5](https://github.com/azerozero/grob/compare/v0.36.4...v0.36.5) - 2026-04-11

### Added

- *(mcp)* ajouter le tool grob_hint + header X-Grob-Hint

### Fixed

- *(mcp)* gater grob_hint derrière cfg(feature = "mcp")

## [0.36.4](https://github.com/azerozero/grob/compare/v0.36.3...v0.36.4) - 2026-04-11

### Fixed

- *(security)* résoudre 6 alertes CodeQL/Semgrep cleartext logging

## [0.36.3](https://github.com/azerozero/grob/compare/v0.36.2...v0.36.3) - 2026-04-10

### Other

- *(server)* unifier la logique persist+reload des mutations config

## [0.36.2](https://github.com/azerozero/grob/compare/v0.36.1...v0.36.2) - 2026-04-10

### Added

- *(setup)* valide les credentials par appel API avant acceptation

## [0.36.1](https://github.com/azerozero/grob/compare/v0.36.0...v0.36.1) - 2026-04-10

### Added

- *(cli)* affiche un hint pour grob -- claude sans exec
- *(setup)* permet de saisir un budget cap libre
- *(setup)* rend le fallback provider opt-in
- *(setup)* chaine l'OAuth auto_flow dans le wizard
- *(policies)* add decision token type for transparent agent routing
- *(auth)* auto-detect and setup missing credentials on start

### Fixed

- *(security)* ajoute le guard is_key_denied a la web config API
- *(ci)* gitleaks gere les tag pushes (before=0000000) ([#123](https://github.com/azerozero/grob/pull/123))
- *(ci)* release-tag ecoute develop (pas seulement main) ([#119](https://github.com/azerozero/grob/pull/119))
- *(security)* corrige 5 alertes CodeQL/Semgrep cleartext logging
- *(setup)* respecte flags.yes dans chain_auto_flow
- *(ci)* sync-main ouvre une PR au lieu de pusher directement sur main ([#105](https://github.com/azerozero/grob/pull/105))
- *(ci)* shellcheck SC2086 array idiom pour SHARD_ARG
- *(ci)* ajoute un workflow shim pour debloquer les PR docs-only
- *(ci)* retire mutants du needs[] du summary required (continue-on-error deja actif)
- *(ci)* split shard 3 de mutation testing sur dlp/pii.rs en deux jobs paralleles
- *(ci)* raise mutation testing job timeout to 60 minutes
- *(security)* ignore RUSTSEC-2025-0134, document TLS dep status
- *(security)* ignore RUSTSEC-2025-0134 in cargo audit config
- *(ci)* use read-all global permissions baseline
- *(security)* close 3 policy engine drifts
- *(setup,cli,security)* overhaul wizard flow and fix audit issues
- *(test)* fix wizard W6 proxy test — use /v1 base_url for vidaimock
- *(test)* make wizard E2E tests pass locally
- *(security,docs,ci)* address 5 quick wins from issue #82
- *(ci)* trigger release-tag on PR merge instead of push
- *(ci)* split release-plz into release-pr and release-tag jobs
- *(ci)* remove cargo-semver-checks (binary, not a crate)
- *(semver)* make SpendData pub(crate) instead of non_exhaustive
- *(ci)* fix release flow — homebrew after release, tag push runs all jobs
- *(ci)* make semver-checks non-blocking (continue-on-error)
- *(ci)* add #[non_exhaustive] to SpendData to fix semver-checks
- *(ci)* remove audit-wire path dep (breaks CI), fix shellcheck SC2086
- *(ci+dlp+docs)* actionlint args, URL exfil request blocking, doc sync

### Other

- release v0.36.0 ([#115](https://github.com/azerozero/grob/pull/115))
- bump version to 0.36.0 ([#114](https://github.com/azerozero/grob/pull/114))
- corrige 12 incoherences doc-code identifiees par cli-audit-sync
- *(dlp)* ajoute 30+ tests pour tuer les mutants survivants de pii.rs
- *(cli)* reordonne KNOWN_SUBCOMMANDS alphabetiquement
- *(dlp)* extract token literal to kill chain_width violation
- *(dlp)* cargo fmt sur tests et dfa
- *(dlp)* ajoute 25+ tests pour tuer les mutants survivants de mod.rs et dfa.rs
- *(router)* add 3 targeted tests to kill extract_trailing_literal_byte mutants
- *(router)* add 12 mutant-killer tests for extract_trailing_literal_byte
- *(ci)* harden pipeline — pin tool versions, scope permissions, prune jobs
- *(policies)* mention decision token routing in module doc
- *(e2e)* add T5 HIT Gateway multi-client scenarios
- *(e2e)* add multi-client isolation harness T1-T4
- *(docs)* remove competitive intel from public docs
- *(e2e)* add wizard lifecycle tests and ADR-0008
- release v0.35.1 ([#83](https://github.com/azerozero/grob/pull/83))
- *(claude,agents)* document git flow rules and branch protection
- *(auth)* add doc comments to CredentialStatus fields
- disable semver_check in release-plz (binary, not a crate)
- bump version to 0.35.0
- *(claude)* add prek local setup instructions
- *(tests)* apply cargo fmt formatting
- *(readme)* add project structure, update install URL, normalize dashes
- *(claude)* add git flow and CI/CD documentation
- *(router,dlp)* add tests to kill surviving mutants
- add musl cross-build config, remove leftover kraft.yaml
- release v0.34.0 ([#79](https://github.com/azerozero/grob/pull/79))
- *(ci)* decouple test jobs from slow quality checks

## [0.36.0](https://github.com/azerozero/grob/compare/v0.35.0...v0.36.0) - 2026-04-10

### Added

- *(cli)* affiche un hint pour grob -- claude sans exec
- *(setup)* permet de saisir un budget cap libre
- *(setup)* rend le fallback provider opt-in
- *(setup)* chaine l'OAuth auto_flow dans le wizard
- *(policies)* add decision token type for transparent agent routing
- *(auth)* auto-detect and setup missing credentials on start

### Fixed

- *(security)* corrige 5 alertes CodeQL/Semgrep cleartext logging
- *(setup)* respecte flags.yes dans chain_auto_flow
- *(ci)* sync-main ouvre une PR au lieu de pusher directement sur main ([#105](https://github.com/azerozero/grob/pull/105))
- *(ci)* shellcheck SC2086 array idiom pour SHARD_ARG
- *(ci)* ajoute un workflow shim pour debloquer les PR docs-only
- *(ci)* retire mutants du needs[] du summary required (continue-on-error deja actif)
- *(ci)* split shard 3 de mutation testing sur dlp/pii.rs en deux jobs paralleles
- *(ci)* raise mutation testing job timeout to 60 minutes
- *(security)* ignore RUSTSEC-2025-0134, document TLS dep status
- *(security)* ignore RUSTSEC-2025-0134 in cargo audit config
- *(ci)* use read-all global permissions baseline
- *(security)* close 3 policy engine drifts
- *(setup,cli,security)* overhaul wizard flow and fix audit issues
- *(test)* fix wizard W6 proxy test — use /v1 base_url for vidaimock
- *(test)* make wizard E2E tests pass locally
- *(security,docs,ci)* address 5 quick wins from issue #82
- *(ci)* trigger release-tag on PR merge instead of push
- *(ci)* split release-plz into release-pr and release-tag jobs
- *(ci)* remove cargo-semver-checks (binary, not a crate)
- *(semver)* make SpendData pub(crate) instead of non_exhaustive
- *(ci)* fix release flow — homebrew after release, tag push runs all jobs
- *(ci)* make semver-checks non-blocking (continue-on-error)
- *(ci)* add #[non_exhaustive] to SpendData to fix semver-checks
- *(ci)* remove audit-wire path dep (breaks CI), fix shellcheck SC2086
- *(ci+dlp+docs)* actionlint args, URL exfil request blocking, doc sync

### Other

- bump version to 0.36.0 ([#114](https://github.com/azerozero/grob/pull/114))
- corrige 12 incoherences doc-code identifiees par cli-audit-sync
- *(dlp)* ajoute 30+ tests pour tuer les mutants survivants de pii.rs
- *(cli)* reordonne KNOWN_SUBCOMMANDS alphabetiquement
- *(dlp)* extract token literal to kill chain_width violation
- *(dlp)* cargo fmt sur tests et dfa
- *(dlp)* ajoute 25+ tests pour tuer les mutants survivants de mod.rs et dfa.rs
- *(router)* add 3 targeted tests to kill extract_trailing_literal_byte mutants
- *(router)* add 12 mutant-killer tests for extract_trailing_literal_byte
- *(ci)* harden pipeline — pin tool versions, scope permissions, prune jobs
- *(policies)* mention decision token routing in module doc
- *(e2e)* add T5 HIT Gateway multi-client scenarios
- *(e2e)* add multi-client isolation harness T1-T4
- *(docs)* remove competitive intel from public docs
- *(e2e)* add wizard lifecycle tests and ADR-0008
- release v0.35.1 ([#83](https://github.com/azerozero/grob/pull/83))
- *(claude,agents)* document git flow rules and branch protection
- *(auth)* add doc comments to CredentialStatus fields
- disable semver_check in release-plz (binary, not a crate)
- bump version to 0.35.0
- *(claude)* add prek local setup instructions
- *(tests)* apply cargo fmt formatting
- *(readme)* add project structure, update install URL, normalize dashes
- *(claude)* add git flow and CI/CD documentation
- *(router,dlp)* add tests to kill surviving mutants
- add musl cross-build config, remove leftover kraft.yaml
- release v0.34.0 ([#79](https://github.com/azerozero/grob/pull/79))
- *(ci)* decouple test jobs from slow quality checks

## [0.35.1](https://github.com/azerozero/grob/compare/v0.35.0...v0.35.1) - 2026-04-01

### Added

- *(auth)* auto-detect and setup missing credentials on start

### Fixed

- *(ci)* split release-plz into release-pr and release-tag jobs

### Other

- *(claude,agents)* document git flow rules and branch protection
- *(auth)* add doc comments to CredentialStatus fields
- disable semver_check in release-plz (binary, not a crate)

## [0.34.0](https://github.com/azerozero/grob/compare/v0.33.0...v0.34.0) - 2026-03-31

### Fixed

- *(ci)* remove audit-wire path dep (breaks CI), fix shellcheck SC2086
- *(ci+dlp+docs)* actionlint args, URL exfil request blocking, doc sync

### Other

- *(ci)* decouple test jobs from slow quality checks
- *(server)* extract god functions, fix CI duplication, add spend tracking

## [0.33.0](https://github.com/azerozero/grob/compare/v0.32.0...v0.33.0) - 2026-03-30

### Fixed

- *(ci)* replace archived CLA action with github-script workflow
- *(ci)* add Claude to CLA allowlist and force Node.js 24

### Other

- remove unikernel feature flag and related infrastructure
- add automatic stale branch cleanup workflow
- release v0.32.0 ([#77](https://github.com/azerozero/grob/pull/77))

## [0.32.0](https://github.com/azerozero/grob/compare/v0.31.1...v0.32.0) - 2026-03-30

### Added

- *(security)* add ARM CCA (Realm) TEE backend alongside AMD SEV-SNP
- *(security)* add TEE attestation and FIPS enforcement modules

### Fixed

- *(ci)* add Test (ubuntu-latest) gate job for branch protection
- *(ci)* skip doc-tests on Windows to avoid ring linker failure
- handle missing IPv6 gracefully in test_bind_reuseport_std_ipv6
- *(ci)* correct cargo-hack partition syntax (M/N not count:M/N)
- add #[allow(unsafe_code)] to Windows ACL block in token_store.rs
- cast ioctl constants to libc::Ioctl for musl compatibility, bump to 0.32.0
- gate harness field with #[cfg(feature = "harness")] in all AppConfig initializers
- resolve clippy, rustfmt, and missing field errors for CI
- *(security)* gate TEE ioctl code behind cfg(target_os = "linux")

### Other

- Merge remote-tracking branch 'origin/claude/rust-security-hardening-snCDl' into develop
- increase feature-powerset timeout from 8 to 15 minutes

### Security

- add compile-time unsafe deny, zeroize secrets, and container hardening

## [0.31.1](https://github.com/azerozero/grob/compare/v0.31.0...v0.31.1) - 2026-03-28

### Fixed

- guard dirs usage on feature flag
- *(test)* serialize env-var-dependent DLP tests with mutex
- *(ci)* disable jemalloc on Windows CI and add default impl for SpendTracking::provider_breakdown

## [0.31.0](https://github.com/azerozero/grob/compare/v0.30.1...v0.31.0) - 2026-03-28

### Added

- *(pledge)* add structural tool filtering for LLM payloads (ADR-005)
- add universal tool layer v1 (injection, aliasing, capability gating)
- add unified JSON-RPC 2.0 Control Plane (Phase 1)

### Fixed

- *(ci)* move --timeout flag before -- separator in cargo-mutants
- *(ci)* make Codecov gate conditional on token availability

### Other

- add L2 property tests and L1 error snapshots
- add 5-layer enterprise E2E test scaffolding
- Merge feat/dlp-dynamic-names into develop
- add insta snapshots, cargo-mutants CI, and enforce coverage gate

## [0.30.1](https://github.com/azerozero/grob/compare/v0.30.0...v0.30.1) - 2026-03-27

### Added

- *(ci)* 48/48 pipeline score — all 12 dimensions maxed
- *(ci+dlp)* 85% pipeline score + code audit fixes
- *(ci)* unified pipeline — build→test→push→e2e→release (biomimetic)

### Fixed

- remove wrong crates.io badge, update doc versions to v0.30.0, add property-based DLP tests
- *(ci)* pin cosign-installer to v4.1.1 (no v4 major tag yet)
- *(ci)* bump powerset timeout 5→8 min to cover setup overhead
- *(ci)* remove deprecated rust-cache inputs and fix shellcheck warnings
- *(ci)* bump GitHub Actions to latest major versions
- *(ci)* use rhysd/actionlint@v1 action instead of manual curl
- *(ci)* cargo hack group-features (not partition) + actionlint URL

### Other

- *(ci)* aggressive feature grouping to fix powerset timeout
- *(ci)* shard feature powerset into 4 parallel jobs
- *(ci)* use crane pull from GHCR instead of musl build in e2e
- *(demo)* grob foreground debug in logs pane + fresh audit tail
- *(demo)* grob foreground debug in logs pane + fresh audit tail

## [0.30.0](https://github.com/azerozero/grob/compare/v0.29.13...v0.30.0) - 2026-03-26

### Added

- *(dlp)* PiiAction::Canary + fix deny.toml + clippy

### Fixed

- *(e2e)* restore clean grob-test.toml (remove config-swap pollution)

### Other

- *(demo)* 4-pane tmux — Claude Code + grob watch + logs + audit
- *(demo)* 2-pane real demo — grob exec claude + grob watch
- *(demo)* 4-pane tmux demo + Claude Code takeover at end
- *(demo)* auto-play demo + gitleaks ignore for fake AWS keys
- *(ci)* fix push race — scope pre-push hooks + release-plz paths filter
- *(e2e)* gitignore .bak files, remove tracked backup
- *(deps)* remove resolved advisories from deny.toml ignore list
- *(e2e)* S5 HIT flow script + fix config corruption
- *(e2e)* 100% feature coverage — output DLP + HIT + 3 VidaiMock instances
- *(e2e)* advanced audit/compliance tests + fix key leak in git
- *(e2e)* 98 hurl + fan-out/audit/compliance scripts — 90%+ coverage
- *(e2e)* 94 hurl tests + 12 audit scripts — full feature matrix

## [0.29.13](https://github.com/azerozero/grob/compare/v0.29.12...v0.29.13) - 2026-03-26

### Fixed

- *(ci)* build static musl binary from current commit for e2e
- *(ci)* use crane to pull GHCR image for e2e tests

## [0.29.12](https://github.com/azerozero/grob/compare/v0.29.11...v0.29.12) - 2026-03-26

### Fixed

- *(ci)* e2e tests use binary artifact from test job, not GHCR
- *(ci)* build grob from current commit via rust-cache, not GHCR latest

### Other

- *(deps)* update aws-lc-sys 0.39.0, aws-lc-rs 1.16.2, rustls 0.23.37

## [0.29.11](https://github.com/azerozero/grob/compare/v0.29.10...v0.29.11) - 2026-03-26

### Fixed

- *(cache)* cache hits now pass through format translation

## [0.29.10](https://github.com/azerozero/grob/compare/v0.29.9...v0.29.10) - 2026-03-26

### Fixed

- *(e2e)* relax cache-hit assertions for CI stability

## [0.29.9](https://github.com/azerozero/grob/compare/v0.29.8...v0.29.9) - 2026-03-26

### Fixed

- *(e2e)* jwks_refresh_interval=5s for fast JWKS retry in CI

## [0.29.8](https://github.com/azerozero/grob/compare/v0.29.7...v0.29.8) - 2026-03-26

### Fixed

- *(ci)* single e2e job using GHCR image + podman pod

## [0.29.7](https://github.com/azerozero/grob/compare/v0.29.6...v0.29.7) - 2026-03-26

### Fixed

- *(e2e)* N13 health endpoint path (/healthz -> /health)

## [0.29.6](https://github.com/azerozero/grob/compare/v0.29.5...v0.29.6) - 2026-03-26

### Added

- *(e2e+ci)* pod-based CI job, audit chain, compliance + virtual key tests

## [0.29.5](https://github.com/azerozero/grob/compare/v0.29.4...v0.29.5) - 2026-03-26

### Fixed

- *(auth+compat)* JWKS EC P-256 support + OpenAI response translation

## [0.29.4](https://github.com/azerozero/grob/compare/v0.29.3...v0.29.4) - 2026-03-26

### Added

- *(e2e)* VidaiMock + Makefile + 69 passing tests
- *(e2e)* black-box test suite under tests/e2e/

### Other

- cli-cycle improvements — sync, diagrams, bench split

## [0.29.3](https://github.com/azerozero/grob/compare/v0.29.2...v0.29.3) - 2026-03-24

### Fixed

- *(server)* gate webhook relay on both policies + watch features

### Other

- *(readme)* clarify install options — brew vs curl

## [0.29.2](https://github.com/azerozero/grob/compare/v0.29.1...v0.29.2) - 2026-03-24

### Fixed

- *(bench)* gate policy_rule_count behind #[cfg(feature = "policies")]

## [0.29.1](https://github.com/azerozero/grob/compare/v0.29.0...v0.29.1) - 2026-03-23

### Added

- *(bench)* proxy+policy scenarios + fix --no-default-features CI failure

### Other

- *(adr)* WI-9 federated multi-enterprise HIT authorization

## [0.29.0](https://github.com/azerozero/grob/compare/v0.28.0...v0.29.0) - 2026-03-23

### Other

- *(policies)* remove touchid (not cross-platform), scope WI-8 to yubikey + openbao

## [0.28.0](https://github.com/azerozero/grob/compare/v0.27.0...v0.28.0) - 2026-03-22

### Added

- *(tooling)* policy benchmark, test-util mocks, EventBus no-op, HarnessConfig, otel cfg fix
- *(policies)* WI-7 HIT Gateway — BufferingInput, arg-pattern deny, flag_patterns, receipts, multisig/quorum, approval endpoint

### Other

- update ADRs, benchmarks v0.26.0, OpenAPI spec, README, add policies explanation

## [0.27.0](https://github.com/azerozero/grob/compare/v0.26.0...v0.27.0) - 2026-03-22

### Other

- *(policies)* simplify merge, use enums, builder pattern

## [0.26.0](https://github.com/azerozero/grob/compare/v0.25.3...v0.26.0) - 2026-03-22

### Added

- *(policies)* WI-5/6 quorum voting + multi-sig co-signing
- *(log-export)* WI-3 wire encrypted content emit in dispatch
- *(policies)* WI-2 wire policy evaluation into dispatch handlers
- *(policies)* WI-1 wire config + init for policy engine and HIT

### Other

- gitignore docs/reviews/ (generated audit reports)
- add key pool configuration to CONFIGURATION.md
- sync code→docs gaps (policies, encrypted audit, CLI commands)

## [0.25.3](https://github.com/azerozero/grob/compare/v0.25.2...v0.25.3) - 2026-03-22

### Fixed

- *(docs)* sync stale versions, broken link, routing priority, LOC count

## [0.25.2](https://github.com/azerozero/grob/compare/v0.25.1...v0.25.2) - 2026-03-22

### Fixed

- *(ci)* remove globset dependency from access_policy.rs

## [0.25.1](https://github.com/azerozero/grob/compare/v0.25.0...v0.25.1) - 2026-03-22

### Other

- *(bench)* split bench.rs (1835 lines) into 5 submodules
- add # Errors sections to 5 public APIs + DLP/OAuth diagrams
- gitignore codeql-db/ and codeql-results.sarif

## [0.25.0](https://github.com/azerozero/grob/compare/v0.24.7...v0.25.0) - 2026-03-22

### Added

- *(hit)* P4 HIT tool authorization engine + hash-chained receipts
- *(policies)* P3 wire policy engine into dispatch pipeline
- *(log-export)* P2 encrypted audit export with age envelope encryption

### Other

- P5 HIT quorum voting + multi-sig co-signing design spec

## [0.24.7](https://github.com/azerozero/grob/compare/v0.24.6...v0.24.7) - 2026-03-22

### Added

- *(policies)* implement P1 policy engine with glob-based matching

### Other

- *(adr)* update 0006 with HIT tool interception, auth methods, risk matrix
- *(adr)* 0006 unified policy engine + encrypted audit + HIT gateway

## [0.24.6](https://github.com/azerozero/grob/compare/v0.24.5...v0.24.6) - 2026-03-21

### Fixed

- *(dlp)* align docs and metrics with implementation

## [0.24.5](https://github.com/azerozero/grob/compare/v0.24.4...v0.24.5) - 2026-03-21

### Added

- add brew install to README + CI homebrew test job

### Other

- *(release)* auto-update Homebrew tap on release
- *(readme)* add benchmarks link, contributing section, trim badges
- *(bench)* use req/s header and readable numbers in benchmark tables
- translate French to English + deduplicate diagrams
- convert 17 ASCII diagrams to Mermaid across 9 files

## [0.24.4](https://github.com/azerozero/grob/compare/v0.24.3...v0.24.4) - 2026-03-21

### Fixed

- *(ci)* scope gitleaks to pushed commits only

## [0.24.3](https://github.com/azerozero/grob/compare/v0.24.2...v0.24.3) - 2026-03-21

### Fixed

- *(deps)* resolve 5 security advisories + harden pre-push hooks

## [0.24.2](https://github.com/azerozero/grob/compare/v0.24.1...v0.24.2) - 2026-03-21

### Fixed

- *(ci)* use gitleaks binary instead of paid org action

### Other

- add gitleaks secret scanning to CI pipeline
- *(bench)* add AWS benchmark results with competitor comparison
- *(roadmap)* clarify XDP DLP (byte scan, no JSON needed) + single-node gains
- *(roadmap)* upgrade Phase 4.4 with Hyperscan kernel DLP
- *(roadmap)* complete rewrite with Tier 4 mesh + pricing + benchmarks

## [0.24.1](https://github.com/azerozero/grob/compare/v0.24.0...v0.24.1) - 2026-03-21

### Other

- *(bench)* align bench clients with real server optimizations

## [0.24.0](https://github.com/azerozero/grob/compare/v0.23.1...v0.24.0) - 2026-03-21

### Added

- *(bench)* 5 payload sizes matching real tool traffic

## [0.23.1](https://github.com/azerozero/grob/compare/v0.23.0...v0.23.1) - 2026-03-20

### Fixed

- *(ci)* limit feature powerset to depth 2 (66 combos instead of 1561)

## [0.23.0](https://github.com/azerozero/grob/compare/v0.22.1...v0.23.0) - 2026-03-20

### Added

- *(bench)* escalation mode with visual bar charts

## [0.22.1](https://github.com/azerozero/grob/compare/v0.22.0...v0.22.1) - 2026-03-20

### Fixed

- *(ci)* install cargo-semver-checks before running it

## [0.22.0](https://github.com/azerozero/grob/compare/v0.21.0...v0.22.0) - 2026-03-20

### Fixed

- resolve merge conflicts (accept enhanced bench)

## [0.21.0](https://github.com/azerozero/grob/compare/v0.20.1...v0.21.0) - 2026-03-19

### Added

- *(cli)* grob bench — self-contained performance evaluation

### Other

- clean up project tree structure
- correct benchmark headline to pure overhead (~100us)
- add direct-to-mock baseline for accurate overhead calculation
- add benchmark headline to README (227us P50 with all features)
- audit signing + proxy overhead infrastructure

## [0.20.1](https://github.com/azerozero/grob/compare/v0.20.0...v0.20.1) - 2026-03-19

### Added

- *(observability)* x-grob-overhead-duration-ms header + DLP benchmark scenarios

## [0.20.0](https://github.com/azerozero/grob/compare/v0.19.2...v0.20.0) - 2026-03-19

### Added

- multi-account key pool + config promotion pipeline

## [0.19.2](https://github.com/azerozero/grob/compare/v0.19.1...v0.19.2) - 2026-03-19

### Fixed

- *(windows)* suppress clippy/dead-code warnings in Win32 FFI module

## [0.19.1](https://github.com/azerozero/grob/compare/v0.19.0...v0.19.1) - 2026-03-19

### Fixed

- *(ci)* semver-checks baseline from git tag instead of crates.io

## [0.19.0](https://github.com/azerozero/grob/compare/v0.18.0...v0.19.0) - 2026-03-19

### Added

- *(security)* mTLS client certs for providers + DLP key rotation

### Other

- *(ci)* add cargo-semver-checks and Semgrep SAST

## [0.18.0](https://github.com/azerozero/grob/compare/v0.17.1...v0.18.0) - 2026-03-18

### Added

- security hardening + grob watch + OTel + virtual keys + log export + compliance + docs

## [0.17.1](https://github.com/azerozero/grob/compare/v0.17.0...v0.17.1) - 2026-03-17

### Fixed

- *(ux)* gracefully disable providers with missing API keys instead of crashing

## [0.17.0](https://github.com/azerozero/grob/compare/v0.16.2...v0.17.0) - 2026-03-16

### Added

- *(security)* Merkle tree batch signing for audit log + Ed25519 support

## [0.16.2](https://github.com/azerozero/grob/compare/v0.16.1...v0.16.2) - 2026-03-16

### Fixed

- *(security)* resolve 21 CodeQL alerts (2 critical, 18 high, 1 medium)

## [0.16.1](https://github.com/azerozero/grob/compare/v0.16.0...v0.16.1) - 2026-03-16

### Fixed

- *(security)* upgrade aws-lc-sys 0.37→0.38 and jsonwebtoken 9→10

## [0.16.0](https://github.com/azerozero/grob/compare/v0.15.3...v0.16.0) - 2026-03-16

### Added

- bootstrap UX overhaul — wizard auth/compliance/budget + startup warnings

### Fixed

- upgrade quinn-proto 0.11.13 → 0.11.14 (RUSTSEC-2026-0037 DoS fix)

### Other

- add OWASP LLM Top 10 coverage reference

## [0.15.3](https://github.com/azerozero/grob/compare/v0.15.2...v0.15.3) - 2026-03-09

### Other

- AutoMapper + memchr2 background pre-filter for router (-40%)

## [0.15.2](https://github.com/azerozero/grob/compare/v0.15.1...v0.15.2) - 2026-03-09

### Other

- optimize router (-34%) and DLP pre-filter (-78% clean text)

## [0.15.1](https://github.com/azerozero/grob/compare/v0.15.0...v0.15.1) - 2026-03-09

### Added

- lazy DLP regex compilation + harness mock backend fixes

## [0.15.0](https://github.com/azerozero/grob/compare/v0.14.1...v0.15.0) - 2026-03-08

### Other

- rename AnthropicRequest → CanonicalRequest + add RequestExtensions

## [0.14.1](https://github.com/azerozero/grob/compare/v0.14.0...v0.14.1) - 2026-03-08

### Fixed

- add prompt-caching-scope-2026-01-05 beta flag

## [0.14.0](https://github.com/azerozero/grob/compare/v0.13.2...v0.14.0) - 2026-03-08

### Added

- add --reload flag to grob preset apply

## [0.13.2](https://github.com/azerozero/grob/compare/v0.13.1...v0.13.2) - 2026-03-08

### Fixed

- let Release workflow be sole creator of GitHub Releases

### Other

- remove obsolete examples/oauth_login.rs
- add doc coverage gate to CI and pre-push hook

## [0.13.1](https://github.com/azerozero/grob/compare/v0.13.0...v0.13.1) - 2026-03-08

### Fixed

- convert release to draft before asset upload to avoid immutable error

### Other

- add doc comments to all 430 undocumented public items
- add capabilities inventory and fix 3 accuracy issues
- update DCI report to v0.13.0 (score 8.4/10)
- add ~100 doc comments, curl examples, feature highlights, fix OCI license

## [0.13.0](https://github.com/azerozero/grob/compare/v0.12.4...v0.13.0) - 2026-03-04

### Added

- add record & replay sandwich testing harness

### Fixed

- correct license badge from ELv2 to AGPL-3.0

## [0.12.4](https://github.com/azerozero/grob/compare/v0.12.3...v0.12.4) - 2026-03-03

### Fixed

- use fast-forward for develop→main sync to avoid merge commit pollution

### Other

- fix 11 accuracy issues (stale paths, phantom modules, version bumps)

## [0.12.3](https://github.com/azerozero/grob/compare/v0.12.2...v0.12.3) - 2026-03-03

### Fixed

- remove unsupported crane index annotation (mutate on index not supported)

## [0.12.2](https://github.com/azerozero/grob/compare/v0.12.1...v0.12.2) - 2026-03-03

### Fixed

- upgrade crane to v0.21.2 for --annotation support in release pipeline

## [0.12.1](https://github.com/azerozero/grob/compare/v0.12.0...v0.12.1) - 2026-03-03

### Fixed

- gate DlpPipeline trait impl behind dlp feature flag

## [0.12.0](https://github.com/azerozero/grob/compare/v0.11.2...v0.12.0) - 2026-03-03

### Added

- add MCP tool matrix feature (calibration, scoring, bench engine)

### Other

- doc-forge audit — fix 9 accuracy issues, fill config gaps, update LLM layer
- add comprehensive project documentation (Diataxis + LLM layer)

## [0.11.2](https://github.com/azerozero/grob/compare/v0.11.1...v0.11.2) - 2026-03-02

### Fixed

- add OCI annotations to container images for GHCR description

## [0.11.1](https://github.com/azerozero/grob/compare/v0.11.0...v0.11.1) - 2026-03-02

### Added

- add Windows platform support via #[cfg] guards

## [0.11.0](https://github.com/azerozero/grob/compare/v0.10.3...v0.11.0) - 2026-03-02

### Added

- add pass-through provider mode for wildcard model routing

## [0.10.3](https://github.com/azerozero/grob/compare/v0.10.2...v0.10.3) - 2026-03-02

### Other

- extract ProviderBase, clean code audit fixes, and MS Rust guidelines

## [0.10.2](https://github.com/azerozero/grob/compare/v0.10.1...v0.10.2) - 2026-03-02

### Other

- split large files to fit 200-500 line ideal zone

## [0.10.1](https://github.com/azerozero/grob/compare/v0.10.0...v0.10.1) - 2026-03-02

### Fixed

- use -X theirs strategy in sync-main workflow for conflict resolution

## [0.10.0](https://github.com/azerozero/grob/compare/v0.9.0...v0.10.0) - 2026-03-02

### Added

- trait contracts + adaptive provider scoring
- codebase hardening — dead code, JWT cache, handler dedup, feature flags, tests
- wire dead code into handlers and remove #[allow(dead_code)]
- *(dx)* add nextest, insta, tracing-test, coverage, cargo-chef

### Fixed

- enable git_only mode in release-plz for tag-based versioning
- configure release-plz to bump from git tags instead of crates.io
- use current_month() in migration test to avoid month rollover failure
- remove invalid release_branch field from release-plz.toml

### Other

- split god modules and extract submodules for maintainability
- clean code overhaul — split god modules, extract functions, add tests
- apply cargo fmt formatting
- release v0.9.0 ([#5](https://github.com/azerozero/grob/pull/5))
- add develop branch workflow and auto-merge release PRs
- enable auto-merge for release-plz PRs

## [0.9.0](https://github.com/azerozero/grob/compare/v0.1.3...v0.9.0) - 2026-02-26

### Added

- wire dead code into handlers and remove #[allow(dead_code)]
- *(dx)* add nextest, insta, tracing-test, coverage, cargo-chef

### Fixed

- remove invalid release_branch field from release-plz.toml

### Other

- add develop branch workflow and auto-merge release PRs
- enable auto-merge for release-plz PRs

### Added

- **Budget enforcement**: global, per-provider, and per-model monthly spend limits (`[budget]`, `budget_usd`)
- **Spend tracking**: persistent monthly spend in `~/.grob/spend.json` with auto-reset
- **`grob spend` command**: show current month's spend breakdown by provider and model
- **Spend in `grob status`**: shows spend summary line
- **Dynamic pricing**: fetches model prices from OpenRouter API at startup (refreshes every 24h)
- **OAuth cost tracking**: OAuth/subscription requests correctly tracked as $0
- **Rate limit visibility**: parses and logs Anthropic rate limit headers, warns when low
- **Prometheus metrics**: `grob_spend_usd`, `grob_request_cost_usd`, `grob_ratelimit_hits_total`, `grob_ratelimit_tokens_remaining`, `grob_input_tokens_total`, `grob_output_tokens_total`
- **CI: cargo-audit** (security advisories), **cargo-deny** (licenses/bans), **cargo-machete** (unused deps)

### Fixed

- **Security**: HTML-escape OAuth callback parameters to prevent reflected XSS
- **Security**: Use constant-time comparison for API key authentication (`subtle` crate)
- **Security**: Redact API keys in `/api/config` JSON response
- **Security**: Remove sensitive data from debug logs (OAuth codes, PKCE verifiers, token responses, upstream bodies)
- **Bug**: Default port mismatch (serde default was 3456, docs/template was 13456) -- now consistently 13456
- **Bug**: `auth_type` value in default config template used `"api_key"` instead of correct `"apikey"`
- **Bug**: `grob model` hid providers without explicit `enabled = true` (now uses `is_enabled()`)
- **Bug**: Parse errors returned HTTP 500 instead of HTTP 400
- **Bug**: `SIGCONT` used for process existence check instead of signal 0 (no side effects)
- **Docs**: Removed all stale Admin UI / web UI / RapidSpec references (no admin UI exists)
- **Docs**: Fixed OAuth callback HTML: "admin panel" references changed to "terminal"
- **Docs**: Fixed default config template: removed non-existent "web UI" references
- **Docs**: Rewrote design-principles.md for CLI-only project (removed Admin UI sections)
- **Docs**: Removed Admin UI references from gemini-integration.md
- **Docs**: Fixed CONFIGURATION.md values: tracing path, `omit_system_prompt` default, `auto_sync` default, `auth_type` value
- **Docs**: Added missing `project_id`/`location` Vertex AI fields to CONFIGURATION.md
- **Docs**: Fixed OAUTH_SETUP.md: "Future" endpoints label (already implemented), added refresh/delete endpoints
- **Docs**: Updated stale model names (claude-sonnet-4-5 → 4-6, claude-opus-4-1 → 4-6) across presets, configs, tests
- **Docs**: OpenAI streaming and tool calling marked as unsupported but were implemented
- **Docs**: Documented `[server.tracing]`, `prompt_rules`, `inject_continuation_prompt`, preset `sync_interval`/`auto_sync`
- **Docs**: Rewrote CLAUDE.md for actual project architecture (was stale RapidSpec template)

### Changed

- **License**: Switched from Elastic License v2 (ELv2) to **AGPL-3.0** with commercial dual licensing
- **Dependency**: `metrics-exporter-prometheus` now uses `http-listener` feature only (removes OpenSSL-licensed `aws-lc-sys`)

### Removed

- Unused dependencies: `config`, `dashmap`, `oauth2`, `tiktoken-rs`, `tokio-stream`, `tower`, `tower-http`

## [0.7.0](https://github.com/azerozero/grob/compare/v0.1.3...v0.7.0) - 2026-02-23

### Added

- publish container image to ghcr.io on release

### Other

- PAT for release-plz, branch protection, copyright fix
