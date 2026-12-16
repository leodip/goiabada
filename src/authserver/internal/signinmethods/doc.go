// Package signinmethods defines the auth server's ordered sign-in method registry and fixed
// defaults (#1109). It separates protocol properties (stable identifier, factor kinds, assurance
// flags and ordered AMR values) from ceremony flow wiring (allowed levels, enrollment requirement,
// holding predicate, deployment/account needs, fallback linkage and step routing), and is the
// single authority for level 1 and level 2 method selection, holding checks, level-2 proof
// recognition and mandatory-level issuance checks.
package signinmethods
