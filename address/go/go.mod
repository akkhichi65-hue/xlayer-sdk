module multi_address

go 1.25.4

require (
	github.com/davecgh/go-spew v1.1.1 // indirect
	github.com/pmezard/go-difflib v1.0.0 // indirect
	github.com/stretchr/testify v1.11.1 // indirect
	golang.org/x/crypto v0.45.0 // indirect
	golang.org/x/sys v0.38.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

replace golang.org/x/crypto v0.45.0 => patch.socket.dev/gopatch/d7bbbb40-1cde-49ad-87ea-d839fcc1dc8e v0.45.0-socketpatch.1
