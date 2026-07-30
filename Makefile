# Install pipe-wrap as a bubblewrap drop-in (pipe-wrap + bwrap symlink).
PREFIX  ?= /usr/local
BINDIR  ?= $(PREFIX)/bin
MANDIR  ?= $(PREFIX)/share/man/man1
BASHCOMPDIR ?= $(PREFIX)/share/bash-completion/completions
ZSHCOMPDIR  ?= $(PREFIX)/share/zsh/site-functions
APPARMORDIR ?= /etc/apparmor.d

.PHONY: all build release check security-check unsafe-inventory test dist dist-check test-packaging platform-info test-e2e test-e2e-cgroup test-e2e-apparmor test-e2e-selinux test-e2e-privileged test-differential test-consumers test-consumers-strict install install-native install-bwrap-compat install-apparmor uninstall uninstall-native uninstall-bwrap-compat clean

all: release

build:
	cargo build

release:
	cargo build --release

dist:
	sh scripts/dist.sh

dist-check:
	rm -rf dist .dist-check
	SOURCE_DATE_EPOCH=1700000000 DIST_DIR=.dist-check/one sh scripts/dist.sh >/dev/null
	SOURCE_DATE_EPOCH=1700000000 DIST_DIR=.dist-check/two sh scripts/dist.sh >/dev/null
	cmp .dist-check/one/pipe-wrap-$$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1).tar.gz .dist-check/two/pipe-wrap-*.tar.gz
	cd .dist-check/one && sha256sum -c SHA256SUMS
	mkdir -p .dist-check/unpacked && tar -xzf .dist-check/one/pipe-wrap-*.tar.gz -C .dist-check/unpacked
	cd .dist-check/unpacked/pipe-wrap-* && cargo build --locked --quiet && cargo test --locked --quiet
	rm -rf .dist-check

test-packaging:
	sh tests/packaging.sh

test:
	cargo test --quiet

platform-info:
	@uname -a
	@rustc -vV
	@printf 'architecture: '; uname -m
	@printf 'cgroup filesystem: '; stat -fc %T /sys/fs/cgroup 2>/dev/null || echo unavailable
	@cat /proc/self/cgroup 2>/dev/null || true
	@if test -r /sys/kernel/security/lsm; then printf 'LSMs: '; cat /sys/kernel/security/lsm; fi
	@if test -r /sys/module/apparmor/parameters/enabled; then printf 'AppArmor: '; cat /sys/module/apparmor/parameters/enabled; fi
	@if command -v getenforce >/dev/null 2>&1; then printf 'SELinux: '; getenforce; fi

check:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
	cargo test --quiet
	cargo build --release

security-check: unsafe-inventory
	cargo audit --deny warnings

unsafe-inventory:
	sh scripts/unsafe-inventory.sh

test-e2e:
	PIPE_WRAP_REQUIRE_SANDBOX=1 cargo test --quiet --test integration -- --ignored

test-e2e-cgroup:
	test "$(CGROUP_MODE)" = v1 -o "$(CGROUP_MODE)" = v2
	PIPE_WRAP_REQUIRE_SANDBOX=1 PIPE_WRAP_TEST_CGROUP_MODE="$(CGROUP_MODE)" cargo test --quiet --test integration -- --ignored

test-e2e-apparmor:
	test "$$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y
	command -v aa-exec >/dev/null
	PIPE_WRAP_REQUIRE_SANDBOX=1 PIPE_WRAP_TEST_APPARMOR=1 cargo test --quiet --test integration -- --ignored

test-e2e-selinux:
	command -v getenforce >/dev/null
	test "$$(getenforce)" = Enforcing
	PIPE_WRAP_REQUIRE_SANDBOX=1 PIPE_WRAP_TEST_SELINUX=1 cargo test --quiet --test integration -- --ignored

test-e2e-privileged:
	PIPE_WRAP_REQUIRE_SANDBOX=1 PIPE_WRAP_REQUIRE_NESTED_MOUNTS=1 cargo test --quiet --test integration -- --ignored

test-differential:
	test -n "$(BWRAP_REFERENCE)" || { echo "Set BWRAP_REFERENCE to a pinned upstream bwrap binary (0.11.x; a distro package is often older)" >&2; exit 2; }
	BWRAP_REFERENCE="$(BWRAP_REFERENCE)" cargo test --quiet --test differential -- --ignored

test-consumers:
	sh tests/consumer-acceptance.sh

test-consumers-strict:
	PIPE_WRAP_REQUIRE_CONSUMERS=1 sh tests/consumer-acceptance.sh

install: install-native install-bwrap-compat

# No `release` prerequisite on purpose. The documented flow builds as the user
# and then runs `make install` as root; re-invoking cargo there fails, because
# root has neither ~/.cargo/bin on PATH nor a rustup default toolchain. Verify
# the artifact exists instead of rebuilding it.
install-native:
	@test -x target/release/pipe-wrap || { \
		echo "target/release/pipe-wrap not found — run 'make release' as your user before installing" >&2; \
		exit 2; }
	install -d "$(DESTDIR)$(BINDIR)"
	install -m 755 target/release/pipe-wrap "$(DESTDIR)$(BINDIR)/pipe-wrap"
	install -d "$(DESTDIR)$(MANDIR)"
	install -m 644 man/pipe-wrap.1 "$(DESTDIR)$(MANDIR)/pipe-wrap.1"
	install -d "$(DESTDIR)$(BASHCOMPDIR)"
	install -m 644 completions/bash/pipe-wrap "$(DESTDIR)$(BASHCOMPDIR)/pipe-wrap"
	install -d "$(DESTDIR)$(ZSHCOMPDIR)"
	install -m 644 completions/zsh/_pipe-wrap "$(DESTDIR)$(ZSHCOMPDIR)/_pipe-wrap"

install-bwrap-compat: install-native
	@test ! -e "$(DESTDIR)$(BINDIR)/bwrap" || test -L "$(DESTDIR)$(BINDIR)/bwrap" -a "$$(readlink "$(DESTDIR)$(BINDIR)/bwrap")" = pipe-wrap || { echo "Refusing to replace existing $(DESTDIR)$(BINDIR)/bwrap" >&2; exit 1; }
	ln -sfn pipe-wrap "$(DESTDIR)$(BINDIR)/bwrap"
	@test ! -e "$(DESTDIR)$(MANDIR)/bwrap.1" || test -L "$(DESTDIR)$(MANDIR)/bwrap.1" -a "$$(readlink "$(DESTDIR)$(MANDIR)/bwrap.1")" = pipe-wrap.1 || { echo "Refusing to replace existing bwrap.1" >&2; exit 1; }
	ln -sfn pipe-wrap.1 "$(DESTDIR)$(MANDIR)/bwrap.1"
	@test ! -e "$(DESTDIR)$(BASHCOMPDIR)/bwrap" || { echo "Refusing to replace existing bwrap completion" >&2; exit 1; }
	@test ! -e "$(DESTDIR)$(ZSHCOMPDIR)/_bwrap" || { echo "Refusing to replace existing _bwrap completion" >&2; exit 1; }
	install -m 644 completions/bash/bwrap "$(DESTDIR)$(BASHCOMPDIR)/bwrap"
	install -m 644 completions/zsh/_bwrap "$(DESTDIR)$(ZSHCOMPDIR)/_bwrap"
	@echo "Installed $(DESTDIR)$(BINDIR)/pipe-wrap and bwrap -> pipe-wrap"
	@echo "Optional: make install-apparmor   # requires root, enables userns on Ubuntu"

install-apparmor:
	install -d "$(DESTDIR)$(APPARMORDIR)"
	install -m 644 apparmor/pipe-wrap "$(DESTDIR)$(APPARMORDIR)/pipe-wrap"
	install -m 644 apparmor/bwrap "$(DESTDIR)$(APPARMORDIR)/bwrap"
	@if [ -z "$(DESTDIR)" ] && command -v apparmor_parser >/dev/null 2>&1; then \
		apparmor_parser -r "$(APPARMORDIR)/pipe-wrap" "$(APPARMORDIR)/bwrap"; \
		echo "AppArmor profiles loaded."; \
	else \
		echo "Copied profiles to $(DESTDIR)$(APPARMORDIR) (load with apparmor_parser -r)."; \
	fi

uninstall: uninstall-bwrap-compat uninstall-native

uninstall-native:
	rm -f "$(DESTDIR)$(BINDIR)/pipe-wrap" "$(DESTDIR)$(MANDIR)/pipe-wrap.1"
	rm -f "$(DESTDIR)$(BASHCOMPDIR)/pipe-wrap" "$(DESTDIR)$(ZSHCOMPDIR)/_pipe-wrap"

uninstall-bwrap-compat:
	@if test -L "$(DESTDIR)$(BINDIR)/bwrap" && test "$$(readlink "$(DESTDIR)$(BINDIR)/bwrap")" = pipe-wrap; then rm -f "$(DESTDIR)$(BINDIR)/bwrap"; fi
	@if test -L "$(DESTDIR)$(MANDIR)/bwrap.1" && test "$$(readlink "$(DESTDIR)$(MANDIR)/bwrap.1")" = pipe-wrap.1; then rm -f "$(DESTDIR)$(MANDIR)/bwrap.1"; fi
	@if test -f "$(DESTDIR)$(BASHCOMPDIR)/bwrap" && cmp -s completions/bash/bwrap "$(DESTDIR)$(BASHCOMPDIR)/bwrap"; then rm -f "$(DESTDIR)$(BASHCOMPDIR)/bwrap"; fi
	@if test -f "$(DESTDIR)$(ZSHCOMPDIR)/_bwrap" && cmp -s completions/zsh/_bwrap "$(DESTDIR)$(ZSHCOMPDIR)/_bwrap"; then rm -f "$(DESTDIR)$(ZSHCOMPDIR)/_bwrap"; fi

clean:
	cargo clean
