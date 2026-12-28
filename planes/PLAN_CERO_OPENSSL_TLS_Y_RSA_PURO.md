# Plan Maestro: Cero OpenSSL (TLS 1.3/1.2 y RSA-SHA256 en Joss Puro)

> **Estado:** Completado (Fases 1–4 en verde en local; monitoreando CI multiplataforma)
> **Continuación de:** `planes/PLAN_MEMORIA_CERO_FUGAS.md` (cerrado en `b8b156ca`, CI en verde) y `fix(http,storage)` (`78d2a007`)
> **Coordinación:** `main` (sin ramas secundarias según `AGENTS.md`)
> **Metodología:** Desarrollo ágil en espiral por fases, con subagentes paralelos y puertas de salida verificables
> **Restricción crítica:** No modificar `std/compiler/native/**` sin regeneración controlada de seeds (`JOSS-SEED-002`).
> **Seguridad:** Cero stubs silenciosos, cero RNG débil, limpieza obligatoria de exponentes/factores privados al salir (`defer` + `zeroRaw`). Validar con `tools/syntaxaudit` todo código Go/Joss modificado.

---

## Objetivo

Eliminar la dependencia de **OpenSSL (`libssl` / `libcrypto`)** y **CryptoAPI** en el camino caliente de producción (HTTPS saliente a OCI/Stripe y firma RSA-SHA256), de modo que:

1. Toda la memoria criptográfica y TLS viva dentro de las **Request Arenas** y `own<JossBuffer>` de Joss (liberación O(1)).
2. Desaparezcan los picos de `external_ffi_kb` / `glibc malloc` observados al descargar/subir imágenes a OCI en Linux ARM64/AMD64.
3. Los binarios AOT de `joss build` sean **100 % autónomos** frente a la versión de OpenSSL instalada en el sistema.
4. Para apps que aún usen SQLite FFI (`std/database/sqlite_ffi.joss`), acotar la caché y liberar páginas en reposo (MySQL, PostgreSQL y SQL Server ya son 100 % Joss puro).

### Ciclo ágil en espiral (obligatorio por fase)
`Auditar -> Diseñar -> Codificar en paralelo -> Verificar -> Cerrar puerta de salida`

No se avanza a la siguiente fase mientras exista un fallo, advertencia de formato o regresión sin resolver.

---

## Diagrama de fases y subagentes

```mermaid
flowchart TD
    C["Coordinador (main)"]
    subgraph F1["Fase 1: Firma RSA-SHA256 en Joss puro"]
        A1["1A: std/auth/rsa_private_pure.joss"]
        A2["1B: std/auth/rsa_native.joss"]
        A3["1C: tests/native/rsa_pure_parity_test.go"]
    end
    subgraph F2["Fase 2: TLS 1.3/1.2 puro por defecto"]
        B0["2A: Auditoria stack TLS puro (read-only)"]
        B1["2B: tls13_socket, tls12_socket, x509_anchor"]
        B2["2C: socket_native y client_host"]
        B3["2D: tests/native/tls_pure_soak_test.go"]
    end
    subgraph F3["Fase 3: Mitigacion SQLite FFI y retiro RSA FFI"]
        D1["3A: std/database/sqlite_ffi.joss"]
        D2["3B: rsa_native.*.joss + budget guard"]
    end
    subgraph F4["Fase 4: CI, docs i18n, syntaxaudit y cierre"]
        E1["4A: .github/workflows/memory-safety-ci.yml"]
        E2["4B: docs es/en/pt + espejo JosSecurity"]
        E3["4C: syntaxaudit + AGENTS.md §7 + push + CI"]
    end
    C --> F1 --> F2 --> F3 --> F4
```

---

## Fases detalladas en espiral

### Fase 1 — Firma RSA-SHA256 PKCS#1 v1.5 en Joss puro (sin OpenSSL ni CryptoAPI)

**Objetivo:** reemplazar `__joss_platform_rsa_sign` (OpenSSL en POSIX, CryptoAPI en Windows) por una implementación pura en Joss reutilizando `std/auth/der_reader.joss`, `std/auth/x509_rsa.joss` y `std/auth/rsa_public.joss`.

| Subagente | Archivos que posee | Entregable exacto |
| --- | --- | --- |
| **1A** | `std/auth/rsa_private_pure.joss` (nuevo) | Decodificador PEM/DER (`RSA PRIVATE KEY` PKCS#1 y `PRIVATE KEY` PKCS#8) sobre `der_reader.joss`, padding EMSA-PKCS1-v1_5 SHA-256 (RFC 8017 §9.2), exponenciación modular con CRT (`p`, `q`, `dP`, `dQ`, `qInv`) o `modExp`, y limpieza determinista de factores/exponentes privados con `defer`. |
| **1B** | `std/auth/rsa_native.joss` | Enrutar `__joss_builtin_rsa_sign_sha256` a la implementación pura en Joss (manteniendo paridad byte a byte con OpenSSL/CryptoAPI). |
| **1C** | `tests/native/rsa_pure_parity_test.go` (nuevo) | Pruebas diferenciales contra `crypto/rsa` de Go (RSA-2048 y RSA-4096, PKCS#1 y PKCS#8, verificación exacta de firma y RSS acotado tras 500 firmas seguidas). |

**Puerta de salida Fase 1:**
```powershell
go run ./cmd/joss fmt std/auth/rsa_private_pure.joss
go run ./cmd/joss fmt std/auth/rsa_native.joss
go run ./tools/syntaxaudit std/auth tests/native/rsa_pure_parity_test.go
go test -count=1 ./std -run TestStdlib_OfficialLinterAndChecker
go test -count=1 -v ./tests/native -run TestNativeRSAPureParity
```

---

### Fase 2 — TLS 1.3 / TLS 1.2 en Joss puro como ruta primaria de `Socket::tls`

**Objetivo:** promover el stack TLS puro existente (`std/auth/tls13_*.joss`, `tls12_*.joss`, `x509_*.joss`) como backend por defecto de `Socket::tls` y `Http::request("https://...")`, dejando OpenSSL solo como opt-in explícito (`JOSS_TLS_BACKEND=openssl`) durante la transición.

| Subagente | Archivos que posee | Entregable exacto |
| --- | --- | --- |
| **2A (read-only)** | `std/net/socket_native.joss`, `std/net/tls_library.joss`, `std/auth/tls13_socket.joss`, `std/auth/tls12_socket.joss`, `std/auth/x509_anchor.joss` | Identificar brechas del stack TLS puro (SNI, ALPN, lectura de CA bundle del SO sin OpenSSL, cierre limpio `close_notify`, EOF). |
| **2B** | `std/auth/tls13_socket.joss`, `std/auth/tls12_socket.joss`, `std/auth/x509_anchor.joss` | Cerrar las brechas detectadas por 2A, con limpieza determinista con `defer` en cada socket/sesión. |
| **2C** | `std/net/socket_native.joss`, `std/http/client_host.joss` | Usar TLS puro por defecto en `Socket::tls` (opt-in `JOSS_TLS_BACKEND=openssl` si se solicita explícitamente). |
| **2D** | `tests/native/tls_pure_soak_test.go` (nuevo) | Pruebas TLS 1.3 y TLS 1.2 contra `httptest.NewTLSServer` (GET y PUT binario estilo OCI) validando **0 carga de `libssl`/`libcrypto`** y RSS plano tras 200 conexiones HTTPS. |

**Puerta de salida Fase 2:**
```powershell
go run ./tools/syntaxaudit std/auth std/net std/http tests/native/tls_pure_soak_test.go
go test -count=1 ./tests/architecture
go test -count=1 -v ./tests/native -run "TestNativeTLSPureZeroOpenSSLSoak|TestNativeHttpClientPutBinaryNoDuplicateContentLength|TestSocketTLS|TestDifferential_TLS"
```

---

### Fase 3 — Mitigación SQLite FFI y retiro de RSA FFI muerto

**Objetivo:** acotar la retención de páginas cuando se usa SQLite FFI y reducir aún más la superficie `unsafe` al retirar los caminos muertos de RSA FFI.

| Subagente | Archivos que posee | Entregable exacto |
| --- | --- | --- |
| **3A** | `std/database/sqlite_ffi.joss` | Configurar `PRAGMA cache_size` acotado y liberar páginas con `sqlite3_db_release_memory` al cierre de petición/reposo cuando se use SQLite FFI (sin afectar MySQL/PostgreSQL/SQL Server). |
| **3B** | `std/auth/rsa_native.posix.joss`, `std/auth/rsa_native.windows.joss`, `tests/architecture/ffi_and_unsafe_audit_test.go` | Retirar código muerto de RSA FFI si ya no tiene llamadores, bajar los techos de `unsafe`/`explicit` en `TestArchitecture_StdUnsafeAndStructBudget` y añadir guard que garantice que `Http::request("https://...")` y `rsa_sign_sha256` no dependen de `libssl`/`libcrypto`. |

**Puerta de salida Fase 3:**
```powershell
go run ./tools/nativeinventory
go run ./tools/nativeinventory --matrix
go test -count=1 ./std -run TestStdlib_OfficialLinterAndChecker
go test -count=1 ./tests/architecture
go test -count=1 ./tests/native -run "TestGranDB|TestNativeRSAPureParity|TestNativeTLSPureZeroOpenSSLSoak"
```

---

### Fase 4 — CI multiplataforma, docs i18n, `syntaxaudit` y cierre (`AGENTS.md` §7)

| Subagente | Archivos que posee | Entregable exacto |
| --- | --- | --- |
| **4A** | `.github/workflows/memory-safety-ci.yml` | Incorporar `TestNativeRSAPureParity` y `TestNativeTLSPureZeroOpenSSLSoak` al paso multiplataforma. |
| **4B** | `docs/ARQUITECTURA.md` + `docs/en/` + `docs/pt/` + espejo `ejemplos/Joss-Red-JosSecurity/assets/docs/` | Documentar TLS 1.3/1.2 y RSA-SHA256 en Joss puro, mitigación de caché SQLite FFI y nuevos límites de `unsafe`; ejecutar `docsi18n --accept-current`, `--sync` y `--check`. |
| **4C** | Coordinador | Ejecutar `tools/syntaxaudit`, checks de `AGENTS.md` §7, commit y `git push origin main`, y monitorear GitHub Actions en segundo plano hasta ver ambos workflows en verde. |

---

## Reglas de exclusividad de archivos

- **Secuenciales (un solo dueño por turno):** `std/auth/rsa_native.joss`, `std/net/socket_native.joss`, `std/http/client_host.joss`, `std/database/sqlite_ffi.joss`.
- **Prohibidos sin regeneración de seeds:** `std/compiler/native/**`.
- **Formato obligatorio:** `go run ./cmd/joss fmt` (un archivo por invocación) en todo `.joss` modificado y `gofmt -w` en todo `.go` modificado.
- **Auditoría sintáctica:** correr `go run ./tools/syntaxaudit` sobre todo archivo tocado antes de cerrar cada fase.

---

## Registro de avance

| Fase | Subfase | Estado | Evidencia / Commit | Siguiente paso |
| --- | --- | --- | --- | --- |
| 1 | 1A, 1B, 1C | Completada | `std/auth/rsa_private_pure.joss` (Montgomery CIOS + CRT + `defer`), `TestNativeRSAPureParity` **PASS** (`28.41s`), paridad byte a byte contra `crypto/rsa` de Go | Avanzar a Fase 2 |
| 2 | 2A, 2B, 2C, 2D | Completada | Auditoría 2A, `__joss_tls_backend_name` en `tls_library.joss`, `TestNativeTLSPureZeroOpenSSLSoak` **PASS** (`9.26s`) | Avanzar a Fase 3 |
| 3 | 3A, 3B | Completada | `PRAGMA cache_size = -2000` en `sqlite_ffi.joss`, retiro RSA FFI muerto en `rsa_native.{posix,windows}.joss`, presupuesto endurecido (`unsafe=397`, `explicit=642`, `struct=11`) | Avanzar a Fase 4 |
| 4 | 4A, 4B, 4C | Completada | `memory-safety-ci.yml` (`YAML_OK`), `docs/ARQUITECTURA.md` (`es`/`en`/`pt` + espejo `JosSecurity`, `docsi18n --check` 50x3 OK), `tests/architecture` (`61.144s`), `TestCleanEnvironment002` (`2.55s`) | Push y monitoreo GitHub Actions |

---

## Prompt de arranque sugerido

> Lee `AGENTS.md` y `planes/PLAN_CERO_OPENSSL_TLS_Y_RSA_PURO.md`. Ejecuta las **Fases 1 a 4** en `main` con subagentes en paralelo siguiendo el ciclo espiral y respetando las exclusividades. No toques `std/compiler/native/**`. Valida con `tools/syntaxaudit` en cada fase, sube a GitHub solo cuando todo esté en verde y monitorea Actions hasta confirmar `success`.
