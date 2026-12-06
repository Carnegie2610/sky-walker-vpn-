module skywalker/golib

go 1.26.0

toolchain go1.26.11

require skywalker v0.0.0

require (
	golang.org/x/mobile v0.0.0-20261202152028-1141fba19917 // indirect
	golang.org/x/mod v0.43.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/tools v0.53.0 // indirect
)

// The shared protocol/client code (also used by bridge/).
replace skywalker => ../../go
