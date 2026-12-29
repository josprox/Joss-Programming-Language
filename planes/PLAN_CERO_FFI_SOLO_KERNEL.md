# Plan: Cero FFI de Terceros — Solo Primitivas del Kernel del SO

> Estado: **Fases 1–4 implementadas (Fases 1–2 verificadas en CI 6/6 en `57fb858`; Fases 3–4 en validación final antes de push y CI 6/6)**
> Alcance: Retirar físicamente las últimas 2 librerías FFI de terceros en `std/` (**OpenSSL** y **SQLite3**) más `malloc_trim` para que los binarios compilados con `joss build` dependan **exclusivamente** de primitivas del kernel del sistema operativo.
> Metodología: Trabajo en espiral por fases (`análisis → diseño → implementación → pruebas`) con subagentes en `main`, sin tocar `std/compiler/native/**` (`JOSS-SEED-002`), y validación en GitHub Actions (**6/6 runners** en `Joss CI` y `Memory Safety & Sanitizers CI`) al cierre de cada bloque.
> Avance Fases 1–2: TLS 100 % Joss puro (RSA-2048/3072/4096 + ECDSA P-256 + 82 raíces embebidas + TLS 1.3/1.2 con fallback + `Socket::tls` y `Http::request`), optimizaciones P-256/X25519 (550x/789x menos allocs), 12 archivos OpenSSL/`crypt32.dll` retirados físicamente, `TestArchitecture_ZeroOpenSSLInStd` activo (296 archivos), `unsafe_blocks: 397 → 366`, `explicit_decls: 642 → 618`. CI verde en commit `57fb858`: `Memory Safety & Sanitizers CI` (`52357175348`) 7/7 y `Joss CI` (`52357175382`) 11/11.
> Avance Fases 3–4: Motor SQLite 100 % Joss puro (`sqlite_value.joss`, `sqlite_sql_lexer.joss`, `sqlite_sql_parser.joss`, `sqlite_pure_catalog.joss`, `sqlite_pure_exec.joss`, `sqlite_pure_engine.joss` + codecs/WAL/journal ampliados), 6 archivos retirados físicamente (`sqlite_ffi.joss`, `std/sys/sqlite.*.joss`, `std/sys/malloc_trim.*.joss`), `db_native.joss` sin `unsafe`, limpieza en Go y `docker.go`, `TestArchitecture_OnlyOSKernelExterns` activo (296 archivos, 98 declaraciones `extern`, `dynamic-loader=0`), `unsafe_blocks: 366 → 316`, `explicit_decls: 618`, `native_structs: 11`, y pruebas `TestNativeSQLitePureInterop` + `TestNativeSQLitePureBoundedRSSSoak` + `TestNative_AggressivePruning_CLIAndSQLiteDependencies`.

---

## 1. Auditoría real de `std/`

En todo `std/` **solo quedan 2 librerías FFI de terceros** (MySQL, PostgreSQL y SQL Server ya son 100 % Joss puro sobre TCP):

1. **OpenSSL (`libssl` / `libcrypto` + `crypt32.dll`)**
   - Archivos: `std/net/tls_library.joss`, `std/sys/tls_library.posix.joss`, `std/sys/tls_library.windows.joss`.
   - Enlaces: `pkg/ir/socket_transfer.go`, `pkg/ir/socket_abi.go`, `pkg/backend/native/joss_wire.go`, `std/authority.go`.
   - Tests heredados: `tests/native/tls_lifecycle_test.go`, `std/tls_cache_test.go`.
2. **SQLite3 (`sqlite3` / `libsqlite3.so`)**
   - Archivos: `std/database/sqlite_ffi.joss`, `std/sys/sqlite.darwin+windows.joss`, `std/sys/sqlite.linux.joss`.
   - Uso principal: `std/database/db_native.joss`.

### Bloques 100 % Joss puro ya existentes en el repo
- **`std/auth/`**: `p256.joss`, `p256_field.joss`, `x25519.joss`, `rsa_public.joss`, `rsa_private_pure.joss`, `x509_rsa.joss`, `x509_store.joss`, `tls12_connection.joss`, `tls13_connection.joss`, `tls_pure_http.joss`.
- **`std/database/`**: `sqlite_format.joss`, `sqlite_pager.joss`, `sqlite_pages.joss`, `sqlite_btree.joss`, `sqlite_record.joss`, `sqlite_record_writer.joss`, `sqlite_image_writer.joss`, `sqlite_rollback_journal.joss`, `sqlite_schema_reader.joss`, `sqlite_snapshot.joss`, `sqlite_wal.joss`, `grandb_store.joss`.

---

## 2. Fases de ejecución

### Fase 1 — Completar TLS 100 % Joss puro (RSA + ECDSA P-256, TLS 1.3 + fallback TLS 1.2)
**Objetivo:** que el stack TLS puro de `std/auth/` soporte sitios HTTPS reales (Let's Encrypt, Cloudflare, OCI, GitHub) sin depender de OpenSSL.

- **1A. Verificación X.509 ECDSA P-256 (`std/auth/x509_ecdsa.joss` + `std/auth/x509_store.joss`)**
  - Reusar `std/auth/p256.joss` y `p256_field.joss` para verificar firmas ECDSA-SHA256 en certificados hoja, intermedios y `CertificateVerify` de TLS 1.3/1.2.
  - Unificar `JossX509Store::verifyServerChain` para cadenas mixtas RSA + ECDSA.
- **1B. Almacén de raíces del SO sin `crypt32.dll` ni OpenSSL (`std/auth/x509_store.joss`)**
  - Linux/macOS: lectura directa de bundles PEM del sistema (`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/...`, `/etc/ssl/cert.pem`) + `SSL_CERT_FILE` / `JOSS_CA_BUNDLE`.
  - Windows: bundle PEM embebido/actualizable en `std/auth/` o `JOSS_CA_BUNDLE` (retirando `crypt32.dll`).
- **1C. `Socket::tls` puro y fallback TLS 1.2 (`std/net/socket_object.joss` + `std/auth/tls_pure_http.joss`)**
  - Enrutar `Socket::tls` y `Http::request` por defecto al motor puro (`JossTLS13Connection` con fallback a `JossTLS12Connection` cuando el servidor solo hable TLS 1.2).
- **Verificación de cierre:**
  - `TestNativeTLSPureHTTPS` ampliado con certificados **RSA y ECDSA**, TLS 1.3 y TLS 1.2, PUT binario con `Content-Length` único, y verificación de cero `libssl`/`libcrypto` en `/proc/self/maps` en Linux.

---

### Fase 2 — Retiro físico total de OpenSSL (`libssl` / `libcrypto` / `crypt32.dll`)
**Objetivo:** eliminar físicamente el 100 % del código OpenSSL del repositorio.

- **2A. Retiro en `std/` y `pkg/ir/`**
  - Eliminar `std/net/tls_library.joss`, `std/sys/tls_library.posix.joss`, `std/sys/tls_library.windows.joss`.
  - Limpiar enlaces muertos en `pkg/ir/socket_transfer.go`, `pkg/ir/socket_abi.go`, `pkg/backend/native/joss_wire.go` y `std/authority.go`.
  - Adaptar `tests/native/tls_lifecycle_test.go` y `std/tls_cache_test.go` al contrato de TLS puro.
- **2B. Guardia de arquitectura**
  - Extender `TestArchitecture_ZeroOpenSSLInAuth` → `TestArchitecture_ZeroOpenSSLInStd` (0 referencias a `libssl`, `libcrypto`, `crypt32.dll`, `SSL_CTX` en todo `std/`).
  - Bajar el presupuesto de `unsafe` y `extern` en `TestArchitecture_StdUnsafeAndStructBudget`.
- **Verificación de cierre:**
  - `go test -count=1 ./tests/native ./tests/architecture ./std` y GitHub Actions **6/6** en verde.

---

### Fase 3 — Motor SQLite 100 % Joss puro (conectando `grandb_store.joss` + formato SQLite3 en disco)
**Objetivo:** reemplazar `sqlite_ffi.joss` por el motor SQLite puro en `std/database/`, leyendo y escribiendo archivos `.sqlite` reales compatibles con SQLite3.

- **3A. Auditoría de cobertura de `grandb_store.joss` y `sqlite_*.joss`**
  - Contrastar todas las operaciones actuales de `sqlite_ffi.joss` (`SELECT`, `INSERT`, `UPDATE`, `DELETE`, `CREATE/ALTER TABLE`, `BEGIN/COMMIT/ROLLBACK`, `PRAGMA`, parámetros `int`/`string`/`blob`/`null`, `lastInsertId`, `affectedRows`, migraciones de JosSecurity y sesiones en DB) contra lo que ya implementan `grandb_store.joss`, `sqlite_btree.joss`, `sqlite_pager.joss`, `sqlite_wal.joss` y `sqlite_rollback_journal.joss`.
- **3B. Completar brechas del motor puro (`std/database/sqlite_pure.joss` + `std/database/grandb_store.joss`)**
  - Persistencia atómica en disco (header SQLite3 + B-tree + rollback journal / lock de archivo mediante syscalls de archivo del SO).
  - Paridad total de tipos binarios (`BLOB` con NUL bytes), `INTEGER`, `TEXT`, `REAL`, `NULL` y transacciones concurrentes protegidas por `Mutex` + `defer`.
- **3C. Conmutación en `std/database/db_native.joss`**
  - Cambiar `JossDbState::openSQLite` y las llamadas de `grandb.joss` para usar el motor puro por defecto.
- **Verificación de cierre:**
  - `grandb_and_crypto_native_test.go`, `tutorial_web_probe_test.go`, migraciones de `Joss-Red-JosSecurity`.
  - Test de compatibilidad abriendo un `.sqlite` creado por Joss desde un lector SQLite estándar y viceversa.
  - Test de soak de memoria (RSS plano sin fuga externa).

---

### Fase 4 — Retiro físico total de `sqlite3` FFI, blindaje y cierre
**Objetivo:** cero librerías FFI de terceros en todo el repositorio; solo primitivas del kernel del SO.

- **4A. Retiro físico**
  - Eliminar `std/database/sqlite_ffi.joss`, `std/sys/sqlite.darwin+windows.joss`, `std/sys/sqlite.linux.joss` y cualquier símbolo `sqlite3_*` en `pkg/ir/` y `std/authority.go`.
  - Evaluar y retirar `std/sys/malloc_trim.linux.joss` si ya no hay `dlopen`/FFI que fragmente glibc.
- **4B. Guardia definitiva "Solo Kernel del SO"**
  - Nueva prueba `TestArchitecture_OnlyOSKernelExterns` que permita **únicamente** bibliotecas del sistema operativo:
    - Windows: `KERNEL32.dll`, `ws2_32.dll`, `bcrypt.dll`, `USER32.dll`, `SHELL32.dll`.
    - macOS: `/usr/lib/libSystem.B.dylib`.
    - Linux/POSIX: syscalls y `libc` del SO.
  - Prohibir explícitamente `dlopen`, `LoadLibrary`, `sqlite3`, `libssl`, `libcrypto`, `crypt32.dll` y cualquier `.so`/`.dll`/`.dylib` de terceros en `std/`.
- **4C. Documentación, inventario y validación transversal**
  - Regenerar `migration/native-inventory.json`, `languageCatalog.json` y `CATALOGO_NATIVO.md`.
  - Actualizar `docs/ARQUITECTURA.md` (`es`/`en`/`pt` + espejo `ejemplos/Joss-Red-JosSecurity/assets/docs/`).
  - Ejecutar `docsi18n --check`, validación §7 completa de `AGENTS.md`, y confirmar **6/6 runners** en verde en `Joss CI` y `Memory Safety & Sanitizers CI`.
