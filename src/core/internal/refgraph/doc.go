// Package refgraph reads the source tree as a reference graph: which package imports which,
// which files a production build excludes, and the markdown tables ARCHITECTURE.md holds as data.
// The source root itself is core/sourceroot's, the one declaration the tree-wide guards and the
// auth server's schemadump share (#480).
//
// It is the half of the tree-wide guards that is not a test. core/guard keeps every Assert* and
// reporting half and reads the tree through this package. It lives under core/internal because
// nothing outside core has a reason to name it (#431).
package refgraph
