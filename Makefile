.PHONY: build
build:
	cargo build --release --locked
	cp target/release/crt-sh-rust target/release/crt.sh
