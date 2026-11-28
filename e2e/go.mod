module mmp/e2e

go 1.24.0

require (
	mmp/client v0.0.0
	mmp/common v0.0.0
)

require (
	github.com/go-sql-driver/mysql v1.7.1
	github.com/ncruces/go-sqlite3 v0.30.0 // indirect
	github.com/ncruces/julianday v1.0.0 // indirect
	github.com/tetratelabs/wazero v1.9.0 // indirect
	golang.org/x/sys v0.37.0 // indirect
)

replace (
	mmp/client => ../mmp-client
	mmp/common => ../mmp-common
)
