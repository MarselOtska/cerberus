// Package bench is CerberusBench: a set of known attack and benign changes,
// each a small repository at a base and a head commit, and a harness that runs
// the deterministic layer of `cerberus scan` over every one and scores it
// (ADR 0013). It calls no model and uses no network.
package bench
