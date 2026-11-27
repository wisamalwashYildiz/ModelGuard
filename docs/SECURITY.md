# ModelGuard threat model

- Security asset: assurance that the deployed binary IDS decision meets a fixed-evaluation-set contract.
- Threat: unsafe changes to threshold, model bytes, preprocessing, feature order, decision semantics, environment configuration.
- Trusted base: artifact identification, score generation environment, anchor dataset and labels, software verifier, binding of source/configuration to deployment.
- Fail closed on invalid thresholds, disabled inference, changed label semantics or decision tag.
- Rescore after changed model hash, preprocessing tag, feature order, environment tag, or anchor hash.
- **Not protected**: arbitrarily compromised code lying about its identity; live distribution shift; input fabrication; unverified client parser; denial of service; compromised source-label provenance; untrusted pickle execution.
- Current evaluation is an applied research demonstration, not a penetration-testing or production-certified security product.
