# Packaging pipe-wrap

`pipe-wrap` is the canonical executable identity. The optional `bwrap` name is a
compatibility alias and may conflict with a distribution's Bubblewrap package.

## Staged installation

```sh
make install-native DESTDIR="$pkgdir" PREFIX=/usr
make install-bwrap-compat DESTDIR="$pkgdir" PREFIX=/usr
make install-apparmor DESTDIR="$pkgdir" PREFIX=/usr
```

`install-bwrap-compat` refuses to replace a foreign `bwrap` executable, man
page, or Bash completion. Package managers must not let Bubblewrap and
pipe-wrap own the same unmanaged paths. Distro maintainers may use their native
alternatives mechanism if they establish a coordinated alternatives group;
this project does not register one automatically.

Rollback is split similarly:

```sh
make uninstall-bwrap-compat DESTDIR="$pkgdir" PREFIX=/usr
make uninstall-native DESTDIR="$pkgdir" PREFIX=/usr
```

The compatibility uninstall removes the executable and man aliases only when
they still point to pipe-wrap. Package-manager ownership remains the preferred
way to remove completion and AppArmor files.

## Source artifacts

`make dist` creates `dist/pipe-wrap-VERSION.tar.gz` and `dist/SHA256SUMS` with
sorted paths, numeric ownership, and a normalized timestamp. Set
`SOURCE_DATE_EPOCH` explicitly for reproducible rebuilds. `make dist-check`
constructs the archive twice and compares it byte-for-byte.

`make test-packaging` validates native installation, collision refusal,
compatibility installation, and staged uninstall without touching the host.

## Publication status

The canonical source repository is
<https://github.com/PipeNetwork/pipe-wrap>. Crates.io publication remains
disabled until the project owner confirms maintainer identity and publishing
policy. Downstream packages should retain the explicit unsupported modes
documented in the README rather than adding privilege-mode stubs.
