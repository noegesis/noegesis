module github.com/noegesis/noegesis

go 1.27.0

toolchain go1.27.2

retract (
	// Contains unpatched Phase A consensus, HTTP custodial-signing, CORS/CSRF,
	// and unchecksummed address vulnerabilities; archived/EOL (see SECURITY.md).
	[v0.1.0, v0.9.0]
)
