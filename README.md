# Mopsus rules

Experimental, defensive checks for the [Mopsus casebook](https://mopsus.org/). Each entry in `catalog.json` names its artifact and one or more `mopsus_refs` incident IDs from the [incident database](https://github.com/ye11oc4t/mopsus).

- Sigma matches destructive API calls by non-human identities in normalized audit logs.
- The passive Nuclei matcher reads PHP version banners from captured HTTP responses. A banner is a review signal, not proof of vulnerability. The template defines no request path or method.
- The Rego policy checks supplied Pod manifests for broad token names on AI-agent containers.

## Verify locally

```sh
python -m pip install PyYAML
python tests/check_fixtures.py
opa test rego/ -v
```

CI runs these checks on synthetic events, headers, and Pod manifests. The Python fixtures exercise the catalog's specific Sigma condition and Nuclei regex; they do not certify vendor backend translations or runtime integration. Code and rules are licensed under Apache-2.0.
