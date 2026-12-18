// Package signinmethods defines the auth server's ordered sign-in method registry, fixed
// defaults, deployment policy parser, validator, shared sign-in account lookup and authenticator
// account label source (#1109, #1110). It separates protocol properties (stable identifier, factor
// kinds, assurance flags and ordered AMR values) from ceremony flow wiring (allowed levels,
// enrollment requirement, holding predicate, deployment/account needs, fallback linkage and step
// routing), and is the single authority for parsing stored deployment policies with bounded Warn
// diagnostics, validating ordered policy replacements including mandatory level-2 setup routes,
// projecting method descriptors and shared metadata advice, detecting policy changes and emitting
// committed updated_sign_in_methods_settings audit events, level 1 and level 2 method selection,
// holding checks, level-2 proof recognition, level-2 evidence validation and locked rechecks,
// level-2 removal session-lowering targets, mandatory-level issuance checks, sign-in identifier
// normalization and account resolution by sign-in name, and authenticator enrollment account labels.
package signinmethods
