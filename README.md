# medagent-poisoning-bench

> Work in progress. Results, figures and the full write-up are generated in Phase 6 from real run logs.

An empirical testbed that measures **poisoning attacks on a tool-using clinical LLM agent**. The agent works on synthetic FHIR patient records through an OAuth-secured MCP server. The benchmark tests five poisoning surfaces against the defense families identified in the author's bachelor's thesis, *Poisoning attacks and defensive strategies for LLM-based healthcare systems* (LUT University, 2026, https://urn.fi/URN:NBN:fi-fe20261001130334).

All data is synthetic. Nothing here is medical advice or a claim of clinical or regulatory validity.

## Quickstart (development)

```bash
make setup   # install dependencies, create .env
make test    # run the test suite (no LLM needed)
```

See `SPEC.md` and `docs/SPEC_UPGRADES.md` for the full design.

## License

MIT
