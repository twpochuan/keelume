<!-- generated: non-authoritative -->
# Active Summary

- Project: `P`
- Projection source digest: `sha256:dcd61ee9ce15c5733b4ec8c9c32974b45e1239cb6d0e687f2c0f138c17bc670b`
- Active root: `sha256:abe205575886fd55d4f84493dbac13c5747eb0f663f22995f9572cabaa116859`

## Selected Plan

- `PLAN@1` — `sha256:3bf29e5cfe812b46acdcab5e6c576382f44d70bc174f116724679338ed5fc589`

## Frontier

- `D`

## Requirements

- `R-D` — Downstream (owner `D`)
- `R-U` — Upstream (owner `U`)
- `R-X` — Unrelated (owner `X`)

## Milestones

- `M1` — Compiled
  - Exit conditions: All claims compile
  - WorkPackages: D, U, X

## Selected WorkPackage Specs

- `D@1` — `sha256:6179292a7caaa39cffb5aa2f6ab4242da612966eceed5492e635f14fc33fd337` — Deliver D
- `U@1` — `sha256:2dee9ed4527bde431c1d6d7bca6e84d94d41b4408fd47356c5303421045ab5ea` — Deliver U
- `X@1` — `sha256:22eda9a23eb3e96eead815fd1f7262c4f2f323393d1b26cddb272833a5da43d4` — Deliver X

## Claims

- `{"acceptance_id":"A-D","kind":"acceptance","work_package_id":"D"}` — `sha256:9f0ae78d5991696131962bbc4af6235860ccfe733fce200a8a467599107ec0a3`
  - `{"kind":"requirement","requirement_id":"R-D"}` — `sha256:1ab6539a3154621984d64db4b69b13da15d81826ec1db67797cfc97f05dc5281`
- `{"acceptance_id":"A-U","kind":"acceptance","work_package_id":"U"}` — `sha256:1959853e83a735a030211e7b64cd2ed91167df44b28d945b270abeea4a3e8363`
  - `{"kind":"requirement","requirement_id":"R-U"}` — `sha256:9ff3ae7ac96d1e714c730ea3ad17ba8944ad70c0b267255a9786f12e936ba237`
- `{"acceptance_id":"A-X","kind":"acceptance","work_package_id":"X"}` — `sha256:8cfecda4d8b265cdbfb2fa9d4ccf45d7f51a6cd0f88340aad1fb31a2320889a0`
  - `{"kind":"requirement","requirement_id":"R-X"}` — `sha256:a145edd6ce031c721d389c9c5a9884476b827a5724f183419af6b739f06987c9`
- `{"downstream_work_package_id":"D","kind":"dependency","upstream_work_package_id":"U"}` — `sha256:5e37d58e5a3976820be7573ee9e321e0d59e982c976d085da0a5a4605694e87b`
  - `{"kind":"work_package","work_package_id":"U"}` — `sha256:a1a3ec0287046997c3e6d75a605add7dd3f902f462f905497cbf2c57f0c1c5e8`
- `{"kind":"active_root"}` — `sha256:abe205575886fd55d4f84493dbac13c5747eb0f663f22995f9572cabaa116859`
  - `{"kind":"plan_root"}` — `sha256:3bf29e5cfe812b46acdcab5e6c576382f44d70bc174f116724679338ed5fc589`
  - `{"kind":"project"}` — `sha256:0b8882121ccd4f5fbfc7d6885453e5a9793b0383a320126b8fbf57809d390050`
  - `{"kind":"work_package_spec_root","work_package_id":"D"}` — `sha256:6179292a7caaa39cffb5aa2f6ab4242da612966eceed5492e635f14fc33fd337`
  - `{"kind":"work_package_spec_root","work_package_id":"U"}` — `sha256:2dee9ed4527bde431c1d6d7bca6e84d94d41b4408fd47356c5303421045ab5ea`
  - `{"kind":"work_package_spec_root","work_package_id":"X"}` — `sha256:22eda9a23eb3e96eead815fd1f7262c4f2f323393d1b26cddb272833a5da43d4`
- `{"kind":"allowed_paths","work_package_id":"D"}` — `sha256:741722745aebf82361facf04dbad5c678c27a82bc4014f082574cb9787b0be4f`
  - Dependencies: None
- `{"kind":"allowed_paths","work_package_id":"U"}` — `sha256:7dcd6023cc85f0f04a41f0261dc9f7b4cec6e313a4ef7a4e9e1701de3857d654`
  - Dependencies: None
- `{"kind":"allowed_paths","work_package_id":"X"}` — `sha256:c78fbdc0cf24b9b708131b443db97693baeb434eb583c3b89cd622edcb4608b1`
  - Dependencies: None
- `{"kind":"integration_outcome","work_package_id":"D"}` — `sha256:08f00165b32b8268cfb31857bb872bb9c8db4a3f4bb20640e69edf9d683138cb`
  - Dependencies: None
- `{"kind":"integration_outcome","work_package_id":"U"}` — `sha256:29a233cd50305f46a238189247384c007e2500838b6a445ec47b78282cd077f9`
  - Dependencies: None
- `{"kind":"integration_outcome","work_package_id":"X"}` — `sha256:1a1546f970e3788199321701398fa4901df9cf7b0cd76d366b0fcf9f7b480e83`
  - Dependencies: None
- `{"kind":"milestone","milestone_id":"M1"}` — `sha256:7ab3e366923f29a20fb01fa053e2f7559dc1d870a265b7e50f1828af4f2c3988`
  - `{"kind":"work_package","work_package_id":"D"}` — `sha256:40336d2f935de52f135c211058ddad5397d7dab07d7ef53af4ef88a7761a93b3`
  - `{"kind":"work_package","work_package_id":"U"}` — `sha256:a1a3ec0287046997c3e6d75a605add7dd3f902f462f905497cbf2c57f0c1c5e8`
  - `{"kind":"work_package","work_package_id":"X"}` — `sha256:b807a726ac0663e5bfda900c3fb4bd54a2d249b9193debc05a5a57c08744bc80`
- `{"kind":"milestone_order"}` — `sha256:ac4fcf54bf86d8f8cd28d75152ac0291106f5ac4eefce365f6fce3cfe4ba7c9c`
  - Dependencies: None
- `{"kind":"plan_boundaries"}` — `sha256:d4f29f2d43f9f394fecd338e5a5ba30b8bf0ed5b01b502769d2a73ef15e25e54`
  - Dependencies: None
- `{"kind":"plan_goal"}` — `sha256:c28eaa909779214933e2014561e9bac6f4fb2f3b7e23143ab29942b1cf6a7822`
  - Dependencies: None
- `{"kind":"plan_root"}` — `sha256:3bf29e5cfe812b46acdcab5e6c576382f44d70bc174f116724679338ed5fc589`
  - `{"downstream_work_package_id":"D","kind":"dependency","upstream_work_package_id":"U"}` — `sha256:5e37d58e5a3976820be7573ee9e321e0d59e982c976d085da0a5a4605694e87b`
  - `{"kind":"milestone","milestone_id":"M1"}` — `sha256:7ab3e366923f29a20fb01fa053e2f7559dc1d870a265b7e50f1828af4f2c3988`
  - `{"kind":"milestone_order"}` — `sha256:ac4fcf54bf86d8f8cd28d75152ac0291106f5ac4eefce365f6fce3cfe4ba7c9c`
  - `{"kind":"plan_boundaries"}` — `sha256:d4f29f2d43f9f394fecd338e5a5ba30b8bf0ed5b01b502769d2a73ef15e25e54`
  - `{"kind":"plan_goal"}` — `sha256:c28eaa909779214933e2014561e9bac6f4fb2f3b7e23143ab29942b1cf6a7822`
  - `{"kind":"requirement","requirement_id":"R-D"}` — `sha256:1ab6539a3154621984d64db4b69b13da15d81826ec1db67797cfc97f05dc5281`
  - `{"kind":"requirement","requirement_id":"R-U"}` — `sha256:9ff3ae7ac96d1e714c730ea3ad17ba8944ad70c0b267255a9786f12e936ba237`
  - `{"kind":"requirement","requirement_id":"R-X"}` — `sha256:a145edd6ce031c721d389c9c5a9884476b827a5724f183419af6b739f06987c9`
  - `{"kind":"selected_frontier"}` — `sha256:1129a4009ebf9a43a000979bc62179b38bd132405e6adc0fba3331f12641d1ad`
- `{"kind":"project"}` — `sha256:0b8882121ccd4f5fbfc7d6885453e5a9793b0383a320126b8fbf57809d390050`
  - Dependencies: None
- `{"kind":"requirement","requirement_id":"R-D"}` — `sha256:1ab6539a3154621984d64db4b69b13da15d81826ec1db67797cfc97f05dc5281`
  - `{"kind":"work_package","work_package_id":"D"}` — `sha256:40336d2f935de52f135c211058ddad5397d7dab07d7ef53af4ef88a7761a93b3`
- `{"kind":"requirement","requirement_id":"R-U"}` — `sha256:9ff3ae7ac96d1e714c730ea3ad17ba8944ad70c0b267255a9786f12e936ba237`
  - `{"kind":"work_package","work_package_id":"U"}` — `sha256:a1a3ec0287046997c3e6d75a605add7dd3f902f462f905497cbf2c57f0c1c5e8`
- `{"kind":"requirement","requirement_id":"R-X"}` — `sha256:a145edd6ce031c721d389c9c5a9884476b827a5724f183419af6b739f06987c9`
  - `{"kind":"work_package","work_package_id":"X"}` — `sha256:b807a726ac0663e5bfda900c3fb4bd54a2d249b9193debc05a5a57c08744bc80`
- `{"kind":"selected_frontier"}` — `sha256:1129a4009ebf9a43a000979bc62179b38bd132405e6adc0fba3331f12641d1ad`
  - Dependencies: None
- `{"kind":"stop_conditions","work_package_id":"D"}` — `sha256:d1312914d63763afc6387774607dc3b5aa2ab119ccde5d348c3b6ebc0952dd1b`
  - Dependencies: None
- `{"kind":"stop_conditions","work_package_id":"U"}` — `sha256:0cc57f4eac7d59f72d2c57061d022e8013f595c86c0dd28c68ee32acd2f1cebe`
  - Dependencies: None
- `{"kind":"stop_conditions","work_package_id":"X"}` — `sha256:b2c53aeb4a1b64b21d53fd7b546bbf9f46663100464563983702a59af49a8b7a`
  - Dependencies: None
- `{"kind":"verification","verification_id":"V-D","work_package_id":"D"}` — `sha256:d53a4573cb975efbd756f771a1704518ec9805b5c5b8ecee8e2d641e413244a7`
  - `{"acceptance_id":"A-D","kind":"acceptance","work_package_id":"D"}` — `sha256:9f0ae78d5991696131962bbc4af6235860ccfe733fce200a8a467599107ec0a3`
- `{"kind":"verification","verification_id":"V-U","work_package_id":"U"}` — `sha256:e14198fa7143d3feb2046b46e050740da19fcd6bed4d2a4e00d70c305b7899ae`
  - `{"acceptance_id":"A-U","kind":"acceptance","work_package_id":"U"}` — `sha256:1959853e83a735a030211e7b64cd2ed91167df44b28d945b270abeea4a3e8363`
- `{"kind":"verification","verification_id":"V-X","work_package_id":"X"}` — `sha256:475e2e302bf9d2d5212bad22cbda65aa2142b23417139c4087911417526c8a9a`
  - `{"acceptance_id":"A-X","kind":"acceptance","work_package_id":"X"}` — `sha256:8cfecda4d8b265cdbfb2fa9d4ccf45d7f51a6cd0f88340aad1fb31a2320889a0`
- `{"kind":"work_package","work_package_id":"D"}` — `sha256:40336d2f935de52f135c211058ddad5397d7dab07d7ef53af4ef88a7761a93b3`
  - Dependencies: None
- `{"kind":"work_package","work_package_id":"U"}` — `sha256:a1a3ec0287046997c3e6d75a605add7dd3f902f462f905497cbf2c57f0c1c5e8`
  - Dependencies: None
- `{"kind":"work_package","work_package_id":"X"}` — `sha256:b807a726ac0663e5bfda900c3fb4bd54a2d249b9193debc05a5a57c08744bc80`
  - Dependencies: None
- `{"kind":"work_package_dependency_context","work_package_id":"D"}` — `sha256:112f3fdaf707b93e04a4f09a80c9b7ec673ef7d775019c62a8f358f6a490d7e4`
  - `{"downstream_work_package_id":"D","kind":"dependency","upstream_work_package_id":"U"}` — `sha256:5e37d58e5a3976820be7573ee9e321e0d59e982c976d085da0a5a4605694e87b`
  - `{"kind":"work_package_spec_root","work_package_id":"U"}` — `sha256:2dee9ed4527bde431c1d6d7bca6e84d94d41b4408fd47356c5303421045ab5ea`
- `{"kind":"work_package_dependency_context","work_package_id":"U"}` — `sha256:c4acc57bf78f51f7ccaa4812fc3324fa0ed154238cf295959a4c224670e2aa8e`
  - Dependencies: None
- `{"kind":"work_package_dependency_context","work_package_id":"X"}` — `sha256:d0a5bb6978b5ca46f5d2dfbcf652dca4360208326236603d6374c7ddc20ce35e`
  - Dependencies: None
- `{"kind":"work_package_in_scope","work_package_id":"D"}` — `sha256:cec44c82ce87a452e589a4357e0ef743523916c916926ee8716e080c46917004`
  - Dependencies: None
- `{"kind":"work_package_in_scope","work_package_id":"U"}` — `sha256:7c34050e45bf800280f6c80cf71d2fc06509ac9e0b0df9cec72b49dacba35aa9`
  - Dependencies: None
- `{"kind":"work_package_in_scope","work_package_id":"X"}` — `sha256:e8090c93c893cac705bfa21fec6ef2779edec275244eed74c352b4b1dd2267f5`
  - Dependencies: None
- `{"kind":"work_package_out_of_scope","work_package_id":"D"}` — `sha256:de2b450199e6e06cb644647ea08c461c900c499e7d1399a729a6649f28822d4d`
  - Dependencies: None
- `{"kind":"work_package_out_of_scope","work_package_id":"U"}` — `sha256:10f5c26e6e71ffba7839bb43b4e8b798b3564fa123fde155df1f3af8d98e9991`
  - Dependencies: None
- `{"kind":"work_package_out_of_scope","work_package_id":"X"}` — `sha256:be5b3c0120954be0d019130537aff7eda3c14d2eb128651d574f054ec59cc44c`
  - Dependencies: None
- `{"kind":"work_package_outcome","work_package_id":"D"}` — `sha256:697278ba14ad1b3e95e3040fb9f29d3c501fbf6749b1dcd72f875e1e83983d8b`
  - Dependencies: None
- `{"kind":"work_package_outcome","work_package_id":"U"}` — `sha256:6b088d01ecb5ad423ac48d06ba10b7ddc9dff487a01d8d4e233ad076f0202a45`
  - Dependencies: None
- `{"kind":"work_package_outcome","work_package_id":"X"}` — `sha256:994b5f2b7e0a7a45481f9e8a2be60edeb58407ffec7c49a8c87b5ac3507681c8`
  - Dependencies: None
- `{"kind":"work_package_spec_root","work_package_id":"D"}` — `sha256:6179292a7caaa39cffb5aa2f6ab4242da612966eceed5492e635f14fc33fd337`
  - `{"acceptance_id":"A-D","kind":"acceptance","work_package_id":"D"}` — `sha256:9f0ae78d5991696131962bbc4af6235860ccfe733fce200a8a467599107ec0a3`
  - `{"kind":"allowed_paths","work_package_id":"D"}` — `sha256:741722745aebf82361facf04dbad5c678c27a82bc4014f082574cb9787b0be4f`
  - `{"kind":"integration_outcome","work_package_id":"D"}` — `sha256:08f00165b32b8268cfb31857bb872bb9c8db4a3f4bb20640e69edf9d683138cb`
  - `{"kind":"requirement","requirement_id":"R-D"}` — `sha256:1ab6539a3154621984d64db4b69b13da15d81826ec1db67797cfc97f05dc5281`
  - `{"kind":"stop_conditions","work_package_id":"D"}` — `sha256:d1312914d63763afc6387774607dc3b5aa2ab119ccde5d348c3b6ebc0952dd1b`
  - `{"kind":"verification","verification_id":"V-D","work_package_id":"D"}` — `sha256:d53a4573cb975efbd756f771a1704518ec9805b5c5b8ecee8e2d641e413244a7`
  - `{"kind":"work_package","work_package_id":"D"}` — `sha256:40336d2f935de52f135c211058ddad5397d7dab07d7ef53af4ef88a7761a93b3`
  - `{"kind":"work_package_dependency_context","work_package_id":"D"}` — `sha256:112f3fdaf707b93e04a4f09a80c9b7ec673ef7d775019c62a8f358f6a490d7e4`
  - `{"kind":"work_package_in_scope","work_package_id":"D"}` — `sha256:cec44c82ce87a452e589a4357e0ef743523916c916926ee8716e080c46917004`
  - `{"kind":"work_package_out_of_scope","work_package_id":"D"}` — `sha256:de2b450199e6e06cb644647ea08c461c900c499e7d1399a729a6649f28822d4d`
  - `{"kind":"work_package_outcome","work_package_id":"D"}` — `sha256:697278ba14ad1b3e95e3040fb9f29d3c501fbf6749b1dcd72f875e1e83983d8b`
- `{"kind":"work_package_spec_root","work_package_id":"U"}` — `sha256:2dee9ed4527bde431c1d6d7bca6e84d94d41b4408fd47356c5303421045ab5ea`
  - `{"acceptance_id":"A-U","kind":"acceptance","work_package_id":"U"}` — `sha256:1959853e83a735a030211e7b64cd2ed91167df44b28d945b270abeea4a3e8363`
  - `{"kind":"allowed_paths","work_package_id":"U"}` — `sha256:7dcd6023cc85f0f04a41f0261dc9f7b4cec6e313a4ef7a4e9e1701de3857d654`
  - `{"kind":"integration_outcome","work_package_id":"U"}` — `sha256:29a233cd50305f46a238189247384c007e2500838b6a445ec47b78282cd077f9`
  - `{"kind":"requirement","requirement_id":"R-U"}` — `sha256:9ff3ae7ac96d1e714c730ea3ad17ba8944ad70c0b267255a9786f12e936ba237`
  - `{"kind":"stop_conditions","work_package_id":"U"}` — `sha256:0cc57f4eac7d59f72d2c57061d022e8013f595c86c0dd28c68ee32acd2f1cebe`
  - `{"kind":"verification","verification_id":"V-U","work_package_id":"U"}` — `sha256:e14198fa7143d3feb2046b46e050740da19fcd6bed4d2a4e00d70c305b7899ae`
  - `{"kind":"work_package","work_package_id":"U"}` — `sha256:a1a3ec0287046997c3e6d75a605add7dd3f902f462f905497cbf2c57f0c1c5e8`
  - `{"kind":"work_package_dependency_context","work_package_id":"U"}` — `sha256:c4acc57bf78f51f7ccaa4812fc3324fa0ed154238cf295959a4c224670e2aa8e`
  - `{"kind":"work_package_in_scope","work_package_id":"U"}` — `sha256:7c34050e45bf800280f6c80cf71d2fc06509ac9e0b0df9cec72b49dacba35aa9`
  - `{"kind":"work_package_out_of_scope","work_package_id":"U"}` — `sha256:10f5c26e6e71ffba7839bb43b4e8b798b3564fa123fde155df1f3af8d98e9991`
  - `{"kind":"work_package_outcome","work_package_id":"U"}` — `sha256:6b088d01ecb5ad423ac48d06ba10b7ddc9dff487a01d8d4e233ad076f0202a45`
- `{"kind":"work_package_spec_root","work_package_id":"X"}` — `sha256:22eda9a23eb3e96eead815fd1f7262c4f2f323393d1b26cddb272833a5da43d4`
  - `{"acceptance_id":"A-X","kind":"acceptance","work_package_id":"X"}` — `sha256:8cfecda4d8b265cdbfb2fa9d4ccf45d7f51a6cd0f88340aad1fb31a2320889a0`
  - `{"kind":"allowed_paths","work_package_id":"X"}` — `sha256:c78fbdc0cf24b9b708131b443db97693baeb434eb583c3b89cd622edcb4608b1`
  - `{"kind":"integration_outcome","work_package_id":"X"}` — `sha256:1a1546f970e3788199321701398fa4901df9cf7b0cd76d366b0fcf9f7b480e83`
  - `{"kind":"requirement","requirement_id":"R-X"}` — `sha256:a145edd6ce031c721d389c9c5a9884476b827a5724f183419af6b739f06987c9`
  - `{"kind":"stop_conditions","work_package_id":"X"}` — `sha256:b2c53aeb4a1b64b21d53fd7b546bbf9f46663100464563983702a59af49a8b7a`
  - `{"kind":"verification","verification_id":"V-X","work_package_id":"X"}` — `sha256:475e2e302bf9d2d5212bad22cbda65aa2142b23417139c4087911417526c8a9a`
  - `{"kind":"work_package","work_package_id":"X"}` — `sha256:b807a726ac0663e5bfda900c3fb4bd54a2d249b9193debc05a5a57c08744bc80`
  - `{"kind":"work_package_dependency_context","work_package_id":"X"}` — `sha256:d0a5bb6978b5ca46f5d2dfbcf652dca4360208326236603d6374c7ddc20ce35e`
  - `{"kind":"work_package_in_scope","work_package_id":"X"}` — `sha256:e8090c93c893cac705bfa21fec6ef2779edec275244eed74c352b4b1dd2267f5`
  - `{"kind":"work_package_out_of_scope","work_package_id":"X"}` — `sha256:be5b3c0120954be0d019130537aff7eda3c14d2eb128651d574f054ec59cc44c`
  - `{"kind":"work_package_outcome","work_package_id":"X"}` — `sha256:994b5f2b7e0a7a45481f9e8a2be60edeb58407ffec7c49a8c87b5ac3507681c8`
