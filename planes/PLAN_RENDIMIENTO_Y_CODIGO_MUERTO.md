# Rendimiento y eliminación de código muerto

**Estado** · Fase 0 en ejecución. Las fases 1 a 8 permanecen abiertas hasta reunir evidencia de sus criterios de salida. Este plan continúa la [auditoría de dependencias](PLAN_CERO_FFI_SOLO_KERNEL.md) y respeta los contratos del [plan maestro](PLAN_MAESTRO.md).

**Restricción para todas las fases** · Cero FFI de terceros. La lógica compartida se escribe en Joss. Solo se admiten las primitivas de SO autorizadas y las instrucciones físicas de cada CPU. Go, Rust y C sirven como controles independientes de laboratorio. Sus ejecutables, compiladores y bibliotecas no se enlazan ni se distribuyen con Joss. Ejecutar `TestArchitecture_OnlyOSKernelExterns`, el inventario y la verificación de semillas en cada cambio. No introducir dependencias opcionales para acelerar una carga.

Las metas exploratorias son menos de 10 ms para una firma RSA-2048, menos de 100 ms para 512 KiB por HTTPS local y menos de 30 MiB de RSS en la carga de medios. Contrastar los 150–250 ms por consulta remota con la latencia de red y el tiempo del servidor SQL. No tratar estas cifras como resultados ni extrapolar la red local a OCI.

**Objetivo de rendimiento** · Acercarse a C y Go compilados en cada carga equivalente. Para cada bucle publicar la razón de las medianas de Joss respecto de cada control. La paridad requiere que las diferencias estén dentro del margen de variación y que se mantengan corrección y consumo. No inferir rendimiento global de un solo ejemplo.

## 0. Establecer una referencia reproducible

1. Partir de una revisión con las seis semillas verificadas. Registrar commit, huella de fuentes de la semilla, sistema, CPU, RAM, versión de Go, opciones y estado de cachés. Comparar siempre en la misma máquina, sin otras suites pesadas en paralelo.
2. Medir por separado construcción del CLI, análisis, lowering y verificación, generación de código, arranque y ejecución. Separar arranque frío de proceso caliente y primera petición de tráfico sostenido. Usar el mismo programa, datos, número de hilos y resultado comprobado en ambas revisiones.
3. Ejecutar tres calentamientos y diez repeticiones alternadas de referencia y candidato. Para p95 usar al menos 1.000 peticiones por ronda. Guardar muestras crudas en `build/perf/` y publicar un resumen con mediana, desviación absoluta mediana (MAD), p95, máximo de RSS y tamaño del ejecutable en bytes. Distinguir pico del proceso de máximo entre lecturas puntuales. No mezclar resultados de arquitecturas distintas.
4. Conservar las cargas históricas de Fibonacci, estructuras, arrays y MVC. Repetirlas con ambos compiladores en el mismo equipo. Los tiempos de Linux x86-64 con LLVM de la versión 3.6.8.3 y las cifras antiguas del plan maestro sirven como antecedentes. No acreditan una mejora ni una regresión en Windows. Mantener al menos el rendimiento de la referencia dentro de la variación medida y exigir además resultados correctos, consumo acotado y ausencia de trabajo omitido.

| Carga | Medición principal | Verificación |
|---|---|---|
| Joss AOT, Go, Rust y C | Bucle entero y actualización de un array indexado con dependencia de datos | Misma entrada en ejecución, ancho de entero, orden y resultados. Comparar JIT y AOT sin instrumentación de tiempo |
| CLI mínimo y JosSecurity | Tiempo de análisis, compilación y primer arranque | Salida, errores, código de salida y migraciones en base temporal |
| IR | ns/op, B/op, asignaciones/op | Verificador y dominancia SSA |
| HTTP y TLS local | Peticiones/s, p95 y CPU por petición | Cuerpo exacto, cabeceras, rechazo de certificados inválidos y cancelación |
| SQLite | Tiempo por transacción, bytes escritos y RSS | CRUD, reapertura, integridad, claves foráneas, WAL y rollback con lector independiente |
| Tareas y memoria | Tiempo de espera, RSS tras calentamiento y pausas del GC | Aislamiento, cierre, cancelación y ausencia de crecimiento sostenido |

Comandos iniciales desde la raíz. Verificar primero que cada benchmark ejecuta un programa válido y obtiene el resultado previsto.

```sh
go run ./tools/backendseed --check
go run ./tools/nativeinventory --check
go test ./tools/perfbench
go run ./tools/perfbench
go test ./pkg/ir -run '^$' -bench '^BenchmarkIR_' -benchmem -count=13
go test -v -count=1 -timeout 45m ./tests/native -run '^TestBenchmark_(NativeVsGo_ComputeAndWeb|Phase4OptimizerGains)$'
go test -v -count=1 -timeout 45m ./tests/native -run '^TestNative(SQLitePureInterop|SQLitePureBoundedRSSSoak|TLSPureHTTPS(BinaryDownload)?|WebApp_TutorialWeb_LiveHTTP)$'
```

Los tiempos de `tools/testperf` incluyen preparación y compilación de las pruebas. Usarlos para detectar regresiones de CI. Medir el rendimiento de la aplicación dentro de la carga. Los benchmarks del intérprete Go solo caracterizan el oráculo.

### Comparación con una revisión anterior

Guardar el CLI anterior fuera del árbol de fuentes. En PowerShell, desde la raíz, usar una sesión dedicada. Ajustar la ruta al ejecutable de referencia de la máquina. Conservar los registros completos y comprobar el código de salida de cada prueba. El programa de comparación requiere Go, `rustc` y GCC en el PATH del laboratorio.

```powershell
$env:CGO_ENABLED = '0'
$env:JOSS_PERF_REFERENCE = (Resolve-Path build/perf/reference-de203c9e.exe).Path
go run ./tools/perfbench -reference $env:JOSS_PERF_REFERENCE -gate
$env:JOSS_PERF_BASELINE = '1'
go test -v -count=13 -timeout 45m ./tests/native -run '^TestBenchmark_NativeVsGo_ComputeAndWeb$/^WebApp_TutorialWeb_NativeServer$' *> build/perf/web.log
go test -v -count=1 -timeout 45m ./tests/native -run '^TestBenchmark_MediaBaseline$' *> build/perf/media.log
go test -v -count=1 -timeout 45m ./tests/native -run '^TestBenchmark_SQLiteAndTasks$' *> build/perf/workload.log
go test -v -count=13 -timeout 45m ./tests/native -run '^TestBenchmark_JosSecurityHost$' *> build/perf/jossecurity.log
$env:JOSS_PERF_HTTP_PROFILE = '1'
go test -v -count=1 -timeout 45m ./tests/native -run '^TestBenchmark_NativeVsGo_ComputeAndWeb$/^WebApp_TutorialWeb_NativeServer$' *> build/perf/profile.log
Remove-Item Env:JOSS_PERF_HTTP_PROFILE
$env:JOSS_PERF_HISTORY = '1'
go test -v -count=1 -timeout 45m ./tests/native -run '^TestBenchmark_(JossNativeVsJavaGoCNodePython|Phase4OptimizerGains|NativeVsGo_ComputeAndWeb)$/^Compute_Fib28$' *> build/perf/history.log
```

- `tools/perfbench` verifica las semillas, el inventario y la guardia de bibliotecas. Crea un directorio nuevo en `build/perf/` con entradas, binarios y `report.json`. Los dos bucles de 3.000.000 pasos usan enteros de 64 bits y una semilla diferente por ronda. Cada lectura del segundo bucle depende de la escritura previa. Se cronometra el interior de cada bucle y el proceso completo. La construcción única de cada control se registra aparte.
- Con `-reference` se comparan las medianas de tiempo de cada bucle, proceso completo y RSS final. Con `-gate` una subida superior al 3 % y al doble de la mayor MAD devuelve error tras guardar el informe. Una bajada de al menos 5 % que supera esa dispersión se considera mejora. Repetir los casos marcados como ruidosos. El indicador no cubre la compilación única ni sustituye las pruebas de servicios.
- En los registros de medios e históricos, 0 identifica el candidato y 1 la referencia. Descartar rondas −2, −1 y 0 al agregar. Verificar cada firma y cada byte descargado. Cada proceso abre una conexión TLS 1.2 local nueva, con CA y claves temporales, sin OCI ni datos de usuarios. No estimar p95 de estas diez transferencias.
- En web e IR, descartar las primeras tres repeticiones. El p95 web es el valor 950 de 1.000 latencias ordenadas, alternando `/` y `/saludo/Joss`, con conexión nueva y un cliente. La compilación, la espera hasta el primer 200 y el lote sostenido tienen relojes distintos. SQLite mide 40 ciclos de apertura, inserción, actualización, consulta y cierre tras cinco de calentamiento. El tamaño final del archivo no mide las escrituras físicas.
- El perfil HTTP usa `joss check --cpu -` en una ejecución independiente con telemetría detallada. JosSecurity usa una copia temporal sin credenciales, bases ni claves del proyecto. Mantener la prueba completa de seis destinos y la de migraciones en base temporal fuera de los cronómetros.

**Salida** · Publicar instrucciones, muestras identificables y dispersión por carga. Rechazar procesos fallidos, diagnósticos, resultados parciales y mediciones de trabajo eliminado. Registrar por separado los casos pendientes y repetir antes de aceptar una mejora.

## 1. Perfilador nativo y coste del compilador

Implementar perfilado optativo para `joss server start --profile` y programas nativos. Separar CPU, tiempo de espera, llamadas y asignaciones por función, además de E/S de red, TLS, SQL y GC por petición. Atribuir el coste al origen tras inlining. Acotar buffers y medir la sobrecarga con y sin perfilado. No registrar cuerpos, parámetros, claves ni credenciales.

**Salida** · Una carga conocida permite distinguir trabajo de CPU de espera, comparar perfiles JIT/AOT y comprobar que el camino desactivado conserva salida, memoria y rendimiento. Adjuntar perfiles de compilación por etapa y de la aplicación de medios.

## 2. Tipos y colecciones

En `std/mem/managed_array.joss` ya existen accesos a posiciones contiguas de ocho bytes y rutas para índices enteros. Medir con el IR emitido cuándo se usan y qué comprobaciones, llamadas y conversiones permanecen. Especializar solo cuando el tipo esté demostrado, evitar empaquetado por elemento y reutilizar capacidad. Medir también mapas, cadenas y buffers. Mantener la ruta general de `mixed`, nulabilidad, alias y mutación por referencia.

**Salida** · Comparar acceso secuencial y aleatorio, crecimiento y copias. Probar vacíos, último índice, índices inválidos, cambios de capacidad, precisión, excepciones y raíces de GC en JIT y AOT. Documentar bytes y asignaciones por elemento.

## 3. IR, SSA, inlining y bucles

Medir los pases existentes de `pkg/ir/optimizer.go`, incluidos inlining de hojas, eliminación de cargas, reemplazo escalar, movimiento de invariantes y eliminación de código muerto. Usar dominancia y rangos para retirar solo comprobaciones redundantes. Limitar inlining por coste y tamaño. Mover invariantes puros sin alterar cortocircuitos, overflow ni errores en bucles de cero iteraciones. Preservar la exclusión de efectos en Auto-DP.

**Salida** · Verificar IR antes y después, contar instrucciones y comparar resultados con y sin cada pase. Incluir contraejemplos con mutación, llamadas impuras, ramas, iteraciones vacías y excepciones. Medir además el coste de compilar.

### Trabajo del compilador

Perfilar primero el proyecto grande. Medir CPU y asignaciones del frontend con perfiles de Go y separar el tiempo empleado dentro del backend nativo. Contar lecturas, análisis repetidos, funciones alcanzables, instrucciones IR y bytes emitidos. Elegir los dos costes mayores demostrados.

1. Comprobar si parser, analizador y lowering repiten trabajo con las mismas fuentes. Reutilizar el mismo `PreparedProgram` inmutable sin mezclar plataformas ni opciones.
2. Medir cuánto código queda sin usar después de la selección de capacidades. Ajustar las raíces en el origen y comparar importaciones y tamaño de CLI mínimo, web, SQLite y TLS.
3. Evaluar copias y asignaciones durante serialización y emisión. Probar cada reducción por separado. Mantener verificación de IR, orden de efectos, excepciones y límites de precisión.

**Salida** · Tiempos por etapa antes y después, perfiles comparables y prueba de que una modificación de entrada invalida cualquier resultado reutilizado.

## 4. Código máquina y registros

Contar cargas, escrituras, movimientos y derrames a pila en las funciones más costosas. Ajustar selección y asignación de registros respetando vidas, llamadas, alineación, ABI y registros preservados para x86-64 y AArch64.

**Salida** · Contrastar desensamblado, bytes y tiempos con presión de registros alta y baja. Cubrir llamadas anidadas y ramas. Toda modificación del backend fijado exige regenerar y reproducir las seis semillas con la referencia.

## 5. SIMD y aceleración por hardware

Medir primero la ruta portable de Joss. Seleccionar capacidades comprobadas en ejecución y aislar instrucciones por ISA. Evaluar AES-NI, PCLMULQDQ, AVX2 y BMI2 en AMD64 y NEON, AES y PMULL en ARM64 según la operación. Mantener una ruta portable comprobable sin esas extensiones.

**Salida** · Probar vectores conocidos, paridad de rutas, etiquetas inválidas, bloques parciales y CPU sin la extensión. No debilitar validación, introducir accesos dependientes de secretos ni ejecutar instrucciones sin soporte. Registrar el coste de selección y los tamaños donde la mejora compensa.

## 6. HTTP, TLS, SQL y conexiones persistentes

Desglosar la carga de imágenes en consulta, firma, conexión, negociación, primer byte, transferencia y respuesta al navegador. Medir por separado aciertos y fallos de caché. Evaluar keep-alive y reutilización acotada por origen, reanudación TLS compatible y conexiones y sentencias preparadas SQL por sesión. Probar desconexión, cancelación, caducidad, límites y aislamiento entre usuarios. No repetir escrituras tras respuestas ambiguas.

**Salida** · Verificar contenido binario exacto y errores, contar conexiones y negociaciones, comparar tráfico frío y sostenido. Probar certificados inválidos, rollback y limpieza sin fugas de estado entre peticiones.

Ordenar los experimentos por coste observado. Implementar cada mejora compartida en Joss. Mantener las diferencias por ISA, ABI y SO en sus módulos físicos.

| Hipótesis por comprobar | Experimento | Condición de seguridad |
|---|---|---|
| Copias de buffers HTTP y TLS | Comparar cuerpos de 0, 1, 65.535, 65.536 y 65.537 bytes y 1 MiB, con y sin conexión persistente | Sin truncamiento, doble Content-Length ni cambios en la validación TLS |
| Escrituras completas en SQLite | Medir páginas modificadas y bytes escritos por operación aislada y lote transaccional | Mantener journal, sincronización, exclusión entre procesos, recuperación y publicación sin reemplazo |
| Retención de memoria por petición | Medir varias oleadas con reposo entre ellas y cruzar RSS con `Memory::gcStats()` | Mantener raíces, propiedad de arenas y limpieza idempotente |
| Trabajo del planificador | Comparar una CPU y varias con tareas cortas, temporizadores y cancelación | Sin esperas indefinidas ni pérdida de excepciones o capturas |

## 7. Memoria, código muerto y tamaño de binarios

Medir picos y reposo tras oleadas de solicitudes, tareas y cancelación. Revisar arenas, raíces, liberación por petición y vida de buffers. Comparar símbolos, importaciones y bytes de CLI mínimo, web, SQLite y TLS. Distinguir RSS del proceso de los contadores del Mini-GC.

### Identificar y retirar código muerto

Crear una ficha por candidato con símbolo, archivo, dueño, llamadores, etiquetas de construcción, plataformas, evidencias y prueba que protege su sustitución. Clasificar como alcanzable, condicional, obsoleto demostrado o pendiente. Solo retirar la tercera categoría.

- Empezar por adaptadores de FFI retirados, callbacks sin consumidores, banderas redundantes y duplicación de rutas de llamada. Revisar en particular si el callback de lectura atómica del selector aún tiene consumidores independientes de las primitivas atómicas del planificador.
- Cruzar búsquedas con el grafo de `pkg/analyzer/reachability.go`, las entradas de runtime del IR y los símbolos de las imágenes emitidas. Revisar llamadas por nombre, plugins, catálogo, métodos registrados, configuraciones ligeras, procesos, manejadores de error y destinos alternativos. Una búsqueda sin coincidencias es insuficiente.
- Eliminar una familia por cambio. Añadir una prueba positiva del comportamiento conservado y una negativa que detecte la reaparición del símbolo en el artefacto. Conservar pruebas históricas, guardias, APIs públicas vigentes y rutas de recuperación.
- Si cambia `std/compiler/native/`, reconstruir con la referencia fijada en `migration/native-reference.json`, generar las seis imágenes, ejecutar `--check` y `--reproduce`. Conservar las semillas necesarias para arrancar el CLI.

**Salida** · Inventario revisado con diferencias de símbolos y bytes por destino. Cada eliminación tiene una justificación y una prueba. Las dudas quedan abiertas con un paso concreto para resolverlas.

## 8. Validación transversal y decisión

Umbrales iniciales propuestos, ajustables tras medir la variación natural. Buscar una mejora de al menos 5 % en la métrica principal y superior al doble de la variación entre rondas. Investigar toda regresión superior al 3 % en p95, RSS o tiempo de compilación. Repetir resultados dudosos. Para limpieza sin ganancia medible exigir una reducción verificable de código o dependencias y ausencia de regresiones.

- Comparar stdout y stderr byte a byte y código de salida entre `run` y el ejecutable de `build`. Incluir entradas válidas, errores y cancelación. Mantener las pruebas de arquitectura y los presupuestos de memoria.
- Ejecutar la validación de AGENTS.md §7, las suites nativas específicas y los dos flujos de CI. Separar ejecución real en Windows, Linux y macOS para AMD64 y ARM64 de compilación cruzada y del ensayo Android en dispositivo.
- Si falla un contrato o una mejora depende de desactivar verificaciones, descartar ese cambio y conservar la evidencia. No rebajar límites para cerrar una fase.

## Registro de seguimiento

### Windows AMD64 · 29 de diciembre de 2026

Intel Core i5-10300H, 8 procesadores lógicos, 34.188.722.176 bytes de RAM, Windows 10.0.26300, Go 1.27.3, Rust 1.99.1 MSVC y GCC 16.2.0. Cachés de Go y del SO existentes. Procesos nuevos por ronda, sin otras suites de carga simultáneas. Referencia `de203c9e` limpia, candidato local sobre esa revisión con los cambios de AES, GCM y firma RSA anteriores al plan. CLI compilados con `CGO_ENABLED=0` y `-trimpath`. Semillas verificadas con huella de fuentes `9cc70f77cbdd05eb3c02b2e2b8fb0a5316015f6b96d870b9d1210b0959475d52`.

| Carga del candidato | Mediana | MAD | Alcance |
|---|---:|---:|---|
| IR, lowering y verificación | 122.546 ns/op | 1.016 ns/op | 33.490 B/op y 545 asignaciones/op |
| Volcado textual de IR | 21.950 ns/op | 593 ns/op | 8.732 B/op y 167 asignaciones/op |
| tutorial-web, carga | 8,83 ms | 0,66 ms | Lectura de unidades |
| Análisis y alcanzabilidad | 731,01 ms | 80,48 ms | Mismo programa preparado |
| Lowering y verificación | 1.378,74 ms | 93,78 ms | Incluye optimización |
| Emisión y escritura | 5.991,28 ms | 127,74 ms | 2.715.136 bytes |
| Arranque hasta primer 200 | 259,97 ms | 9,45 ms | Incluye sondeo cada 20 ms |
| Tráfico sostenido | 119,26 peticiones/s | 2,11 | 10.000 respuestas medidas y 3.000 de calentamiento |
| p95 de cada lote | 10,66 ms | 0,41 ms | Mediana de diez percentiles |

Los resultados de IR usan la ruta canónica `LowerAndVerify`. Se comprobaron errores de parser, preparación y lowering y el estado de verificación. La versión previa medía una verificación adicional y descartaba un error del segundo benchmark. No comparar esas dos definiciones como si fueran la misma carga.

En la pasada separada de diagnóstico de tutorial-web se registraron 501 respuestas de `/` y 500 de `/saludo/Joss`, sin errores ni registros omitidos. La CPU media por petición fue 5,43 y 4,63 ms respectivamente, con RSS máximo observado de 7,60 y 7,57 MiB. El muestreo de CPU del proceso no permite atribuir ese tiempo a funciones concretas.

### JosSecurity

Aplicación local basada en `ea43ddda`, con el cambio anterior del controlador de medios y el espejo de documentación local. Se comprobaron las vistas, CSS, archivos públicos, formularios y respuestas de error en las 13 rondas. La copia descartable usó SQLite y excluyó secretos y datos originales. Se generaron 2.182 funciones y 8.454.144 bytes de ejecutable en cada ronda.

| Etapa | Mediana | MAD |
|---|---:|---:|
| Lectura y plugins | 648,05 ms | 76,72 ms |
| Análisis y alcanzabilidad | 965,12 ms | 66,27 ms |
| Lowering y verificación | 6.949,03 ms | 683,63 ms |
| Emisión y escritura | 11.602,02 ms | 1.043,99 ms |
| Inicio hasta detectar el puerto | 43,86 ms | 1,74 ms |
| Primera respuesta completa de la portada | 42,77 ms | 9,21 ms |

La detección del puerto incluye un intervalo de sondeo de 30 ms. La primera petición mide la portada de la copia de prueba, sin OCI. Conservar las dos últimas rondas lentas en los datos originales. Perfilar primero emisión y lowering. Los máximos respectivos fueron 19,51 y 18,28 s.

### SQLite y tareas

Se descartó la primera serie al detectar un tiempo de 0,0000 s para 200 tareas. Se aumentó la carga a 2.000 pares de `async` y `await` secuenciales por proceso para superar la resolución del reloj. Cada proceso comprobó los resultados y que no quedaran manejadores de hilos. El lector independiente verificó las 45 filas, integridad y claves foráneas. Se ejecutaron 13 rondas completas.

| Medida por proceso | Mediana | MAD |
|---|---:|---:|
| 40 ciclos SQLite | 2.900,15 ms | 95,25 ms |
| 2.000 tareas | 64,75 ms | 6,85 ms |
| Pausas acumuladas del GC durante ambos lotes | 277,51 ms | 8,61 ms |
| RSS antes de medir | 5.804.032 B | 0 B |
| RSS después de medir | 6.486.016 B | 2.048 B |
| RSS tras la recolección explícita | 6.035.456 B | 2.048 B |

El archivo final ocupó 8.192 bytes. Queda instrumentar los bytes escritos por operación, incluidos journal y sincronización, antes de decidir cambios en la persistencia. La prueba mide SQLite local y no cuantifica MySQL remoto.

### Cómputo compilado antes de optimizar el backend

Medianas en ms y MAD entre paréntesis, 3.000.000 de pasos por bucle. El tiempo de proceso incluye arranque, ambos bucles, salida y cierre.

| Ejecutable | Enteros | Índices y escrituras | Proceso | Bytes |
|---|---:|---:|---:|---:|
| Joss anterior | 55,70 (2,90) | 226,30 (6,55) | 297,84 (3,91) | 222.720 |
| Joss con cambios de medios | 55,20 (2,65) | 227,60 (11,55) | 296,12 (3,26) | 222.720 |
| Go | 17,41 (0,06) | 25,61 (1,07) | 67,65 (0,89) | 2.508.800 |
| Rust | 19,63 (0,18) | 27,00 (0,32) | 66,67 (1,55) | 162.816 |
| C | 17,12 (0,11) | 27,12 (0,20) | 62,08 (0,84) | 89.230 |

Ambos Joss produjeron el mismo SHA-256 del ejecutable de cómputo y un máximo observado de 4.124.672 bytes tras los bucles. Los cambios de medios mantienen el rendimiento de esta carga. Falta cerrar una diferencia de 3,22× frente a C y 3,17× frente a Go en enteros, y de 8,39× y 8,89× en el bucle indexado. El desensamblado de este último muestra dos divisiones enteras, dos llamadas de array y una llamada al comienzo del bucle. Medir cada coste antes de atribuir el total a las colecciones.

La construcción única del CLI tomó 5,10 s y produjo 46.954.496 bytes. La emisión del programa de cómputo desde el CLI tomó 1,39 s. Son observaciones de preparación. Las comparaciones históricas siguientes usan compilaciones repetidas.

### Cargas históricas

Cada una de las 26 compilaciones por programa produjo el mismo SHA-256 para ambas versiones. Se comprobó salida exacta de JIT y AOT. Las diferencias de arranque con ejecutables idénticos ilustran el ruido de medir procesos cortos. Ninguna demuestra mejoras de ejecución del código generado.

| Carga | Compilación anterior y actual, ms | Proceso anterior y actual, ms | Bytes |
|---|---:|---:|---:|
| Fibonacci 28 | 1.101 y 1.195 | 69,70 y 69,53 | 118.784 |
| Fibonacci 35 | 1.250 y 1.434 | 78,10 y 88,01 | 118.784 |
| Estructuras, arrays y Fibonacci | 1.269 y 1.245 | 249,09 y 228,48 | 166.400 |

Repetir las dos series de compilación de Fibonacci. Sus diferencias superaron el 3 % con MAD de 60 y 89 ms para Fibonacci 28 y de 91 y 312 ms para Fibonacci 35. La referencia histórica de Linux con LLVM no es un control de esta prueba de Windows.

### Imágenes y firma

| Carga | Anterior (MAD) | Cambios de medios (MAD) | Diferencia |
|---|---:|---:|---:|
| Firma RSA-2048 | 1.982,20 ms (94,15) | 639,95 ms (27,15) | −67,7 % |
| HTTPS local, 512 KiB | 15.623,05 ms (325,10) | 3.068,65 ms (118,65) | −80,4 % |
| RSS tras la descarga | 265,10 MiB | 118,68 MiB | −55,2 % |
| Binario de medios | 819.200 B | 822.272 B | +3.072 B |

Las 26 firmas se verificaron con una clave pública generada para la prueba y las 26 respuestas coincidieron byte a byte. El servidor de prueba solo admite TLS 1.2 con AES-128-GCM. Se observó un primer intento TLS 1.3 rechazado por el servidor en cada ejecución. El tiempo HTTPS incluye ese intento y la negociación posterior. Medir el coste de negociación por separado en la fase 6. Aún no se cumplen las metas de tiempo y RSS. El máximo de las lecturas finales fue 277.991.424 B antes y 124.461.056 B después.

### Experimentos posteriores a la referencia y fallos abiertos

- El selector nativo sustituye el resto entero con divisor constante positivo potencia de dos por desplazamiento, sesgo y máscara. El sesgo conserva el signo del dividendo. La prueba de selección comprueba que 4.096 evita la división y 4.097 la conserva en AMD64 y ARM64. Se comprobaron 120 combinaciones por JIT y AOT en Windows AMD64, incluidos los extremos de int64 y divisores vecinos. La referencia fijada reprodujo las seis imágenes con huella de fuentes `7f90b28df1544915b140f7948dc0832612d46f49857009ceffc89a706a94c229`. Pasaron inventario y guardia de bibliotecas del SO.
- La primera comparación del selector con el CLI anterior a este cambio tuvo carga externa alta. El bucle de índices pasó de 376,25 ms (MAD 61,95) a 310,45 ms (MAD 20,95), el ejecutable aumentó de 222.720 a 223.232 bytes y el RSS final permaneció igual. Los tres tiempos quedaron marcados para repetición por dispersión. Repetir con el equipo libre antes de aceptar la optimización. No se ha demostrado paridad con C ni Go.
- [Joss CI de de203c9e en macOS Intel](https://github.com/josprox/Joss-Programming-Language/actions/runs/52465632440/job/162304815873) terminó el quinto proceso de 256 tareas tras imprimir 256. En Windows, una comprobación adicional de la cola reprodujo un retorno al bucle de trabajo durante el cierre. Se vuelve a comprobar si hay trabajo pendiente al despertar bajo el bloqueo. Pasaron el caso antes fallido de la cola, las cinco ejecuciones de 256 tareas, el ensayo de interrupción de Darwin y la compilación para seis destinos. Falta confirmar el cierre en el equipo afectado. El tiempo límite se mantiene.
- La fase 0 permanece abierta hasta repetir las series ruidosas y completar las mediciones de escritura y la validación transversal. El resumen de CPU por ruta disponible hoy no implementa todavía el perfilador por función de la fase 1. Las fases 2 a 8 requieren sus propias pruebas de salida.

### Linux AMD64 · 29 de diciembre de 2026 (línea base)

Intel Xeon Platinum 8581C @ 2,10 GHz, 4 núcleos lógicos, 16.787.316.736 B RAM, Linux 6.18.65 x86_64, Go 1.27.3 (`GOAMD64=v1`), Rust 1.100.0, GCC 13.3.0. Base `57e0ce905ce3aecaf963d39f45b7cb81bc01b574` con la instrumentación de escritura física SQLite y `PeakRSSBytes`/ratios en `perfbench`. Semillas verificadas con huella de fuentes `7f90b28df1544915b140f7948dc0832612d46f49857009ceffc89a706a94c229`. Ejecución secuencial sin carga paralela; registros crudos en `build/perf/phase0-linux-amd64/` y `build/perf/_compute-4222652614/report.json`.

| Carga | Mediana | MAD | Alcance |
|---|---:|---:|---|
| IR, lowering y verificación (`n=10`) | 64.023,5 ns/op | 1.980,0 ns/op | 33.227 B/op y 543 allocs/op |
| Volcado textual de IR (`n=10`) | 12.697,5 ns/op | 209,5 ns/op | 8.730 B/op y 167 allocs/op |
| `tutorial-web`, carga / análisis / lowering / emisión (1 lote) | 1,27 / 408,43 / 857,43 / 2.824,26 ms | n/a | binario `2.748.664 B` |
| `tutorial-web`, primer 200 (1 lote) | 22,79 ms | n/a | RSS puntual `4.218.880 B`, `VmHWM` `4.399.104 B` |
| `tutorial-web`, tráfico sostenido / p95 (1.000 req, 1 lote) | 598,26 req/s | n/a | p50 `1,625 ms`, p95 `2,121 ms`, max `3,483 ms` |
| `Compute_Fib28` (Go interp / Native / Auto) | 263,51 / 2,14 / 2,03 ms | n/a | binarios nativos `49.152 B` |
| `Phase4OptimizerGains` | compilación `212,04 ms` / ejec. `6,87 ms` | n/a | binario `73.728 B` |
| `TestBenchmark_JosSecurityHost` | omitida | n/a | `ejemplos/Joss-Red-JosSecurity` ausente en este checkout |

#### Cómputo compilado (`tools/perfbench`, 3.000.000 iteraciones, `n=10` rondas `1..10`)

Build único del CLI: `7.299,49 ms` (`45.655.048 B`). Builds únicos: Joss `864,03 ms`, Go `152,29 ms`, Rust `337,34 ms`, C `57,29 ms`.

| Ejecutable | Enteros (ms) | Índices y escrituras (ms) | Proceso (ms) | Bytes | RSS puntual final (B) |
|---|---:|---:|---:|---:|---:|
| Joss | 21,350 (0,450) | 72,450 (2,800) | 96,029 (4,060) | 229.552 | 833.536 |
| Go | 13,127 (0,085) | 20,782 (0,276) | 36,240 (0,467) | 2.358.172 | n/d |
| Rust | 14,660 (0,768) | 20,932 (1,449) | 37,828 (2,381) | 4.530.768 | n/d |
| C | 13,155 (0,545) | 20,715 (0,541) | 35,765 (0,662) | 16.272 | n/d |

Razones de medianas Joss / control: **Go** `1,626×` / `3,486×` / `2,650×`; **Rust** `1,456×` / `3,461×` / `2,539×`; **C** `1,623×` / `3,497×` / `2,685×` (Enteros / Índices / Proceso). Nota técnica: en Linux `wait4` `ru_maxrss` hereda el `hiwater_rss` del proceso padre (`~97 MiB` en `go run`), por lo que `tools/perfbench/rusage_unix.go` no reporta ese valor en Linux como pico del hijo; la medición de pico real en Linux usa `VmHWM` de `/proc/<pid>/status`.

#### SQLite y tareas (`n=10`, rondas `1..10`)

| Medida por proceso | Mediana | MAD |
|---|---:|---:|
| 40 ciclos SQLite (80 transacciones de escritura) | 2.441,70 ms | 64,55 ms |
| 2.000 tareas (`async`/`await`) | 91,00 ms | 2,75 ms |
| Pausas acumuladas del GC | 145,52 ms | 3,46 ms |
| Archivo final `bench.sqlite` | 8.192 B | 0 B |
| `bytes_written` / `journal_bytes_written` / total físico | 663.360 / 984.320 / 1.647.680 B | 0 B (**201,1×** el tamaño final) |
| `pages_modified` / `sync_calls` | 160 páginas / 320 llamadas | 0 (2 págs y 4 sync por tx) |
| RSS puntual antes / después / tras GC | 2.224.128 / 2.891.776 / 2.371.584 B | 0 / 6.144 / 6.144 B |

#### Imágenes y firma (`n=10`, rondas `1..10`, binario `827.584 B`)

| Carga | Mediana | MAD |
|---|---:|---:|
| Firma RSA-2048 | 300,95 ms | 5,85 ms |
| HTTPS local, 512 KiB (incluye intento TLS 1.3 rechazado) | 1.374,75 ms | 39,70 ms |
| RSS puntual tras la descarga | 115.290.112 B (109,95 MiB) | 4.096 B |

Las pruebas nativas de verificación (`TestNativeSQLitePureInterop`, `TestNativeSQLitePureBoundedRSSSoak`, `TestNativeTLSPureHTTPS`, `TestNativeTLSPureHTTPSBinaryDownload` y `TestNativeWebApp_TutorialWeb_LiveHTTP`) pasaron al 100 %. La línea base Linux AMD64 de fase 0 queda registrada; los objetivos exploratorios (<10 ms RSA, <100 ms HTTPS 512 KiB, <30 MiB RSS) y la paridad con C/Go se abordan en las fases 1 a 7.

### Fase 1 cerrada (Linux AMD64) · Perfilador nativo y costes del compilador

- **Implementación**: relojes monotónicos y CPU por hilo sin asignación por muestra (`std/sys/cpu.{linux,darwin,posix,windows}.joss`, scratch por hilo via TLS en POSIX), perfilador acotado en Joss puro (`std/system/profiler.joss`: 4.096 sitios, pila 1.024, anillo 1.024, contadores locales por hilo sin bloqueos en `enter`/`exit`, sanitización de rutas sin query/headers/body/secretos), seguimiento de `SourceOrigin` tras inlining y pase optativo `InstrumentProfiler` en `pkg/ir/profiler.go` (coste cero cuando está desactivado), `--profile` / `--profile=<ruta>` en `run`/`build`/`server start`, y `--profile-compiler` en `cmd/joss` + `pkg/backend/native`.
- **Verificación**: `std`, `tests/architecture`, `backendseed --check`, `nativeinventory --check`, `TestNativeProfiler_CPUWaitInlineAllocAndParity`, `TestNativeProfiler_HTTPSummaryAndSecretSanitization`, `TestNativeWebApp_TutorialWeb_LiveHTTP`, `TestNativeTLSPureHTTPSBinaryDownload`, y `perfbench -reference build/perf/reference-57e0ce9 -gate` (deltas `+2,09 %` / `+2,39 %` / `+1,89 %` / `+0,00 %`, dentro de tolerancia).
- **Perfil del compilador (`tutorial-web`, `build/perf/phase1/tutorial_web_compiler_profile.log`)**: `total 4.308,93 ms` (`674.718.464 B` alloc Go) — `seed_exec 2.281,99 ms` (53 %), `analyze 475,99 ms`, `wire_encode 434,69 ms`, `opt 385,97 ms`, `lower 357,67 ms`, `link_libs 191,14 ms`, `reachability 95,76 ms`, `verify 73,09 ms`, `write_bin 9,95 ms`, `wire_decode 1,63 ms`, `load 1,05 ms`. Binario sin perfilar `2.785.536 B`; perfilado `3.137.792 B` (`compute.joss`: `229.576 B` con 0 referencias al perfilador).
- **Perfil de medios (RSA-2048 + TLS 1.3 512 KiB, `build/perf/phase1/media_profile.jsonl`)**: `267` sitios activos, `0` desbordamientos/mismatches. Mayores costes: `JossChaCha20_quarter` (`663.760` llamadas, `1,68 s` self), `JossChaCha20_rotate` (`2.655.040` llamadas, `969 ms` self), `JossChaCha20_block` (`8.297` llamadas, `349 ms` self, `11,68 MB`), `__joss_bi_mont_mul` (`3.084` llamadas, `278 ms` self, `6,71 MB`), `JossPoly1305_tag` (`46` llamadas, `19,03 MB`), `JossTLS13RecordCipher_open` (`43` llamadas, `3,45 s` incl, `26,54 MB`).

### Fase 2 cerrada (Linux AMD64) · Tipos y colecciones

- **Implementación**: buffers de datos hoja (`flags | 8`) para arrays escalares (`std/mem/managed_array.joss`, limpiado antes de almacenar punteros plausibles via `mixed`), literales vacíos tipados (`new_array<i64>`/`<f64>`/`<bool>` en `pkg/ir/lower.go`), exención de `ArrayGetInst`/`ArraySetInst` no creciente en `pkg/ir/loop_gc.go`, ruta rápida visible en IR para arrays contiguos de enteros (`pkg/ir/managed_array.go`), operaciones SWAR de 8 bytes en `std/mem/managed_string.joss` y `managed_map.joss` (sin llamadas indirectas en 7 rutas calientes), escritura directa en `std/mem/buffer.joss`, inventario regenerado y pruebas `tests/native/collections_perf_parity_test.go`. Presupuesto de arquitectura reducido: `unsafe_blocks: 316 → 313`, `explicit_decls: 618 → 611`, `native_structs=11`.
- **Telemetría de colección**: `array<int> n=256` (`35` allocs, `7.104 B`), `map<string,string> n=128` (`545` allocs, `43.328 B` incluyendo claves/valores).
- **Verificación**: `pkg/ir`, `std`, `tests/architecture` completo, `backendseed --check`, `nativeinventory --check`, y `tests/native` (`Collections|ManagedArray|ArrayPush|ArraysAndMaps|AutomaticLoopGC|TypedMapOrder|BinaryMapKeys|ManagedByteStrings|JossBuffer`) en verde.
- **`perfbench -reference build/perf/reference-57e0ce9 -gate` (`build/perf/phase2/perfbench_gate.log`)**:
  - `ScalarMS`: `21,800 → 21,950 ms` (`+0,69 %`, dentro de tolerancia; MAD `0,350`).
  - `IndexedMS`: `75,000 → 31,800 ms` (**`−57,60 %`**, mejora; MAD `0,750`).
  - `ProcessMS`: `99,139 → 56,342 ms` (**`−43,17 %`**, mejora; MAD `1,291`).
  - `RSSAfterBytes`: `835.584 → 856.064 B` (`+1,96 %`, dentro de tolerancia).
  - Razones Joss / control: **Go** `1,665× / 1,527× / 1,554×`; **Rust** `1,491× / 1,510× / 1,488×`; **C** `1,641× / 1,514× / 1,548×` (antes vs C: `1,623× / 3,497× / 2,685×`).

### Fase 3 cerrada (Linux AMD64) · IR, SSA, inlining, bucles y costes del compilador

- **Implementación**: `mem2reg` + `LowerPhisOutOfSSA` (`pkg/ir/mem2reg.go`, `cfg.go`), inlining multi-bloque acotado (`<= 6` bloques, `<= 35` insts, protegiendo stubs `isPluginDispatchCallee`), análisis de rangos enteros + LICM por dominadores + hoisting de cabeceras de array, `autodp.joss` con empaquetado entero biyectivo, índices AST O(1) en `Lowerer`, worklist en `lowerMissingReachableStdlibCalls`, `nilIR()` sin reflexión, caché `runtimeTemplateCache` + caché inmutable de stdlib analizada (`pkg/core/analyzer.go`), análisis transitivo exacto `computeMayThrowFuncs` (`pkg/backend/native/joss_wire.go`), codificación wire sin `binary.Write`, `rt.outBuf` predimensionado (`joss_backend.go`), `link_libraries.go` con `indexImageCalls`, raíces de alcanzabilidad ajustadas (`pkg/analyzer/reachability.go`), inventario regenerado (`912` operaciones).
- **Verificación**: `JOSS_VERIFY_IR_PASSES=1 ./pkg/ir`, `pkg/analyzer`, `pkg/backend/native`, `pkg/core`, `cmd/joss` (incl. `TestPluginDispatchIRAndNativeAOTExecution`), `tests/architecture` completo, `backendseed --check`, `nativeinventory --check`, `tests/native` (`Phase4|AutoDP|Optimization|Differential|Pruning|WebApp_TutorialWeb_LiveHTTP`, `450,990 s`) y **`TestCleanEnvironment002_PEAndELFBinaryInspection_ZeroGoZeroInterpreter` (PASS, `<= 64 KiB`, resuelve el fallo de `57e0ce9` en los 6 runners sin relajar el límite)**.
- **Benchmarks (`build/perf/phase3/`)**:
  - `perfbench -reference build/perf/reference-57e0ce9 -gate`: `ScalarMS 21,700 ms` (MAD `0,150`, `−2,03 %`), `IndexedMS 31,850 ms` (MAD `0,550`, **`−58,17 %`**), `ProcessMS 55,993 ms` (MAD `0,966`, **`−44,23 %`**), `RSSAfterBytes 851.968 B` (`+1,72 %`). Razones Joss/C: **`1,624× / 1,458× / 1,503×`**.
  - `BenchmarkIR_LoweringAndVerification`: mediana `72.891 ns/op` (`38.556 B/op`, **`504 allocs/op`** frente a `543`). `BenchmarkIR_TextualDump`: mediana **`6.894 ns/op`** (`4.385 B/op`, **`93 allocs/op`** frente a `12.697,5 ns/op` y `167 allocs/op`).
  - `--profile-compiler` en `tutorial-web`: `lower 357,67 → 168,91 ms` (**−52,8 %**), `reachability 95,76 → 32,31 ms` (**−66,3 %**), `wire_decode 1,63 → 0,70 ms`, `write_bin 9,95 → 1,15 ms`; permanecen como mayores costes `seed_exec 2.691,28 ms` (53,7 %), `opt 665,72 ms`, `wire_encode 525,39 ms` (`16,3 MB`) y `analyze 514,17 ms`. El tamaño de `tutorial-web` subió temporalmente a `3.260.672 B` por expansión/inlining antes de la asignación real de registros y compresión en fase 4 y poda de raíces en fase 7.




