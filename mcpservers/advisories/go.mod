module github.com/bedag/vexplain/mcpservers/advisories

go 1.26.0

require (
	github.com/bedag/vexplain/sdk v0.0.0
	github.com/modelcontextprotocol/go-sdk v1.9.0
	github.com/stretchr/testify v1.11.1
	golang.org/x/net v0.61.0
)

require (
	github.com/davecgh/go-spew v1.1.2-0.20180830191138-d8f796af33cc // indirect
	github.com/google/jsonschema-go v0.4.3 // indirect
	github.com/pmezard/go-difflib v1.0.1-0.20181226105442-5d4384ee4fb2 // indirect
	github.com/segmentio/asm v1.1.3 // indirect
	github.com/segmentio/encoding v0.5.4 // indirect
	github.com/yosida95/uritemplate/v3 v3.0.2 // indirect
	golang.org/x/oauth2 v0.36.0 // indirect
	golang.org/x/sync v0.24.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.43.0 // indirect
	golang.org/x/time v0.15.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

// The server is a module of the vexplain repository, built and released with the operator, next to the SDK whose
// allowlist of hosts it checks every URL against. This line makes it use that copy of the SDK, in a build without
// go.work too, such as the image's.
replace github.com/bedag/vexplain/sdk => ../../sdk
