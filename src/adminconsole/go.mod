module github.com/leodip/goiabada/adminconsole

go 1.27.4

require (
	github.com/golang-jwt/jwt/v5 v5.4.0
	github.com/leodip/goiabada/core v0.0.0
	github.com/stretchr/testify v1.12.1
	go.yaml.in/yaml/v3 v3.0.6
	golang.org/x/text v0.44.0
)

replace github.com/leodip/goiabada/core => ../core

require (
	github.com/BurntSushi/toml v1.6.0 // indirect
	github.com/stretchr/objx v0.8.0 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/mod v0.43.0 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/tools v0.53.0 // indirect
)
