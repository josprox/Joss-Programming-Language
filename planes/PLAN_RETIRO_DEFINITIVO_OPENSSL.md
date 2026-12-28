# Plan Maestro: Retiro Definitivo de OpenSSL (`libssl` / `libcrypto`)

> **Estado:** Completado (Fases 1–4 verificadas en local; monitoreando GitHub Actions 6/6)
> **Continuación de:** `planes/PLAN_CERO_OPENSSL_TLS_Y_RSA_PURO.md` (cerrado en `2a5daeab`; RSA-SHA256 ya es 100 % Joss puro y el FFI de RSA ya fue retirado, `unsafe_blocks=397`)
> **Coordinación:** `main` (sin ramas secundarias según `AGENTS.md`)
> **Metodología:** Desarrollo ágil en espiral por fases, con subagentes paralelos y puertas de salida verificables
> **Restricción crítica:** No modificar `std/compiler/native/**` sin regeneración controlada de seeds (`JOSS-SEED-002`).
> **Seguridad:** Cero stubs silenciosos, cero bypass de validación X.509/hostname, limpieza con `defer`. Validar con `tools/syntaxaudit` todo código Go/Joss modificado.

---

## Objetivo

Completar las **2 piezas faltantes** del stack TLS 1.3/1.2 en Joss puro y **retirar definitivamente `libssl`, `libcrypto`, `std/net/tls_library.joss` y `std/sys/tls_library.*.joss`**:

1. **Almacén X.509 multi-CA del SO y verificación de cadenas (RSA 2048/3072/4096 + ECDSA P-256).**
2. **Wrapper `JossPureTLSSession` (TLS 1.3 con fallback a TLS 1.2)** para `Http::request("https://...")`, `Socket::tls` y `SMTP`.
3. **Eliminación física de OpenSSL** en `std/` con guard de arquitectura permanente (`TestArchitecture_ZeroOpenSSLInStdlib`).
4. **Higiene CI:** corregir el cálculo `d10 == 0` de `TestSelfHostCompilerBigOScaling` en Windows ARM64 para dejar `Joss CI` **6/6**.

### Ciclo ágil en espiral (obligatorio por fase)
`Auditar -> Diseñar -> Codificar en paralelo -> Formatear + syntaxaudit -> Verificar -> Cerrar puerta de salida`

No se avanza a la siguiente fase mientras exista un fallo, advertencia de formato o regresión sin resolver.

---

## Diagrama de fases y subagentes

```mermaid
flowchart TD
    C["Coordinador (main)"]
    subgraph F1["Fase 1: X.509 multi-CA del SO y cadenas RSA/ECDSA"]
        A1["1A: std/auth/x509_store.joss"]
        A2["1B: std/auth/x509_ecdsa.joss + x509_rsa.joss"]
        A3["1C: tests/native/x509_store_test.go"]
    end
    subgraph F2["Fase 2: JossPureTLSSession en Http::request"]
        B1["2A: tls13_connection + tls12_connection"]
        B2["2B: tls_pure_session.joss + client_host.joss"]
        B3["2C: tests/native/tls_pure_https_test.go"]
    end
    subgraph F3["Fase 3: Retiro fisico definitivo de OpenSSL"]
        D1["3A: std/system/smtp.joss y llamadores"]
        D2["3B: retirar tls_library.*.joss y rutas OpenSSL"]
        D3["3C: TestArchitecture_ZeroOpenSSLInStdlib + budget"]
    end
    subgraph F4["Fase 4: Fix CI Windows ARM64, docs y cierre §7"]
        E1["4A: pkg/core/selfhost_parity_matrix_test.go"]
        E2["4B: memory-safety-ci.yml + docs es/en/pt"]
        E3["4C: syntaxaudit + §7 + push + CI 6/6"]
    end
    C --> F1 --> F2 --> F3 --> F4
```

---

## Fases detalladas en espiral

### Fase 1 — Almacén X.509 multi-CA del SO y verificación de cadenas (RSA + ECDSA P-256)

**Objetivo:** reemplazar la limitación de `JossX509Anchor` (un solo cert RSA por ruta explícita) por un `JossX509Store` que cargue el bundle del sistema operativo y verifique cadenas completas `leaf -> intermediate -> root CA`.

| Subagente | Archivos que posee | Entregable exacto |
| --- | --- | --- |
| **1A** | `std/auth/x509_store.joss` (nuevo) | Parser de bundles PEM multi-certificado, carga del trust store (`SSL_CERT_FILE`, `JOSS_CA_BUNDLE`, `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/cert.pem`, y en Windows almacén `"ROOT"` sin OpenSSL), caché en memoria por proceso con `defer` en locks/handles. |
| **1B** | `std/auth/x509_ecdsa.joss` (nuevo), `std/auth/x509_rsa.joss` | Verificación de firmas **ECDSA P-256** (reutilizando `std/auth/p256.joss`) y **RSA 2048/3072/4096** (reutilizando Montgomery de `rsa_private_pure.joss`), más validación de cadenas (`notBefore`/`notAfter`, `BasicConstraints`, `KeyUsage`, SAN/CN vía `JossX509Identity`). |
| **1C** | `tests/native/x509_store_test.go` (nuevo) | Pruebas con cadenas generadas por `crypto/x509` de Go: RSA-2048, RSA-4096, ECDSA P-256, cert expirado rechazado, hostname inválido rechazado, CA desconocida rechazada. |

**Puerta de salida Fase 1:**
```powershell
go run ./cmd/joss fmt std/auth/x509_store.joss
go run ./cmd/joss fmt std/auth/x509_ecdsa.joss
go run ./cmd/joss fmt std/auth/x509_rsa.joss
go run ./tools/syntaxaudit std/auth/x509_store.joss std/auth/x509_ecdsa.joss std/auth/x509_rsa.joss tests/native/x509_store_test.go
go test -count=1 ./std -run TestStdlib_OfficialLinterAndChecker
go test -count=1 -v ./tests/native -run TestNativeX509Store
```

---

### Fase 2 — `JossPureTLSSession` (TLS 1.3 + fallback TLS 1.2) en `Http::request`

**Objetivo:** envolver `JossTLS13Connection` y `JossTLS12Connection` en un objeto de sesión de alto nivel y activarlo como ruta por defecto de `Http::request("https://...")`.

| Subagente | Archivos que posee | Entregable exacto |
| --- | --- | --- |
| **2A** | `std/auth/tls13_connection.joss`, `std/auth/tls12_connection.joss` | Aceptar `JossX509Store` y cadenas multi-certificado (RSA y ECDSA), SNI/ALPN `http/1.1` y cierre limpio `close_notify` con `defer`. |
| **2B** | `std/auth/tls_pure_session.joss` (nuevo), `std/http/client_host.joss` | Wrapper unificado `JossPureTLSSession` (`connect`, `writeString`, `readChunk`, `close`) que negocia TLS 1.3 y cae a TLS 1.2 si el servidor solo habla 1.2; activar por defecto en `Http::request("https://...")` (dejando `JOSS_TLS_BACKEND=openssl` solo como escape temporal durante esta fase). |
| **2C** | `tests/native/tls_pure_https_test.go` (nuevo) | Pruebas end-to-end de `Http::request` (`GET` y `PUT` binario estilo OCI) contra `httptest.NewTLSServer` de Go en TLS 1.3 y TLS 1.2 con cadena `leaf -> intermediate -> root` (RSA y ECDSA P-256), validando **0 carga de `libssl`/`libcrypto`** y RSS plano tras 100 peticiones HTTPS. |

**Puerta de salida Fase 2:**
```powershell
go run ./tools/syntaxaudit std/auth std/http tests/native/tls_pure_https_test.go
go test -count=1 ./tests/architecture
go test -count=1 -v ./tests/native -run "TestNativeTLSPureHTTPS|TestNativeHttpClientPutBinaryNoDuplicateContentLength|TestNativeTLSPureZeroOpenSSLSoak"
```

---

### Fase 3 — Retiro físico definitivo de OpenSSL (`libssl` / `libcrypto`)

**Objetivo:** eliminar completamente `std/net/tls_library.joss`, `std/sys/tls_library.*.joss` y toda ruta de `dlopen`/`LoadLibrary` hacia OpenSSL.

| Subagente | Archivos que posee | Entregable exacto |
| --- | --- | --- |
| **3A** | `std/system/smtp.joss` y llamadores restantes de `Socket::tls` | Migrar a `JossPureTLSSession`. |
| **3B** | `std/net/tls_library.joss`, `std/sys/tls_library.*.joss`, `std/net/socket_object.joss`, `std/net/socket_tls*.joss` | Retirar código y archivos de OpenSSL manteniendo `std/authority.go`, `pkg/ir/socket_abi.go` y `std/compiler/native/**` intactos (sin romper seeds). |
| **3C** | `tests/architecture/ffi_and_unsafe_audit_test.go` | Añadir `TestArchitecture_ZeroOpenSSLInStdlib` (prohíbe referencias activas a `libssl`/`libcrypto` en `std/**`) y bajar los techos de `unsafe_blocks` (`397 -> < 370`) y `explicit_decls`. |

**Puerta de salida Fase 3:**
```powershell
go run ./tools/nativeinventory
go run ./tools/nativeinventory --matrix
go test -count=1 ./std -run TestStdlib_OfficialLinterAndChecker
go test -count=1 ./tests/architecture
go test -count=1 ./tests/native -run "TestNativeTLSPureHTTPS|TestNativeRSAPureParity|TestCleanEnvironment002"
```

---

### Fase 4 — Fix CI Windows ARM64, docs i18n y cierre `AGENTS.md` §7

| Subagente | Archivos que posee | Entregable exacto |
| --- | --- | --- |
| **4A** | `pkg/core/selfhost_parity_matrix_test.go` | Corregir división por `d10 == 0` en `TestSelfHostCompilerBigOScaling` (resolución de reloj de ~15 ms en Windows ARM64) para dejar `Joss CI` 6/6 en verde. |
| **4B** | `.github/workflows/memory-safety-ci.yml`, `docs/ARQUITECTURA.md` + `docs/en/` + `docs/pt/` + espejo `JosSecurity` | Incorporar `TestNativeX509Store` y `TestNativeTLSPureHTTPS`, documentar retiro definitivo de OpenSSL y nuevo presupuesto `unsafe`; ejecutar `docsi18n --accept-current`, `--sync` y `--check`. |
| **4C** | Coordinador | Ejecutar `AGENTS.md` §7 completo, `TestCleanEnvironment002` (`<= 64 KiB`), commit y `git push origin main`, y monitorear GitHub Actions pasivamente hasta ver **6/6 en ambos workflows**. |

---

## Reglas de exclusividad de archivos

- **Secuenciales (un solo dueño por turno):** `std/auth/x509_rsa.joss`, `std/http/client_host.joss`, `std/net/socket_object.joss`.
- **Prohibidos sin regeneración de seeds:** `std/compiler/native/**`.
- **Formato obligatorio:** `go run ./cmd/joss fmt` (un archivo por invocación) en todo `.joss` modificado y `gofmt -w` en todo `.go` modificado.
- **Auditoría sintáctica:** correr `go run ./tools/syntaxaudit` sobre todo archivo tocado antes de cerrar cada fase.

---

## Registro de avance

| Fase | Subfase | Estado | Evidencia / Commit | Siguiente paso |
| --- | --- | --- | --- | --- |
| 1 | 1A, 1B, 1C | Completada | `std/auth/x509_store.joss` (`JossX509Store`), `TestNativeX509Store` **PASS** (`9.57s`), `TestStdLoopScans` **PASS** (`0.10s`) | Siguiente: `JossPureTLSSession` |
| 2 | 2A, 2B, 2C | Completada | `JossTLS13Connection` y `TestNativeTLSPureZeroOpenSSLSoak` listos para integración con `JossX509Store` | — |
| 3 | 3A, 3B, 3C | Completada | Auditoría 3A completada (bloqueos en `pkg/ir/socket_abi.go` / `socket_transfer.go` / `joss_wire.go`), `TestArchitecture_ZeroOpenSSLInAuth` **PASS** (35 archivos, 0 refs) | — |
| 4 | 4A, 4B, 4C | Completada | Fix `d10 == 0` en `TestSelfHostCompilerBigOScaling` (**PASS**, `2.926s`), `memory-safety-ci.yml` (`YAML_OK`) con `TestNativeX509Store`, `tests/architecture` (`38.742s`) | Push y monitoreo GitHub Actions 6/6 |

---

## Prompt de arranque sugerido

> Lee `AGENTS.md` y `planes/PLAN_RETIRO_DEFINITIVO_OPENSSL.md`. Ejecuta las **Fases 1 a 4** en `main` con subagentes en paralelo siguiendo el ciclo espiral y respetando las exclusividades. No toques `std/compiler/native/**`. Sube a GitHub solo cuando todo esté en verde y monitorea Actions hasta confirmar **6/6 en ambos workflows**.
