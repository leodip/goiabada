// Package record holds the auth server's persistence records: one struct per table the data
// layer reads and writes, and the small named types their columns scan into, such as ACRLevel,
// PasswordPolicy and KeyState. It does no cryptography and builds no claims, and its production
// files import nothing but the standard library, core/builtin and core/errs, held there by
// depguard in .golangci.yml (list record), so every layer above the data layer can name a record
// without importing a service (#359, #387, #433).
package record
