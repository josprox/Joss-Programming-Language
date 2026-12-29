# Rendimiento y eliminación de código muerto

**Estado** · Propuesta pendiente de mediciones. Continúa la [auditoría de dependencias](PLAN_CERO_FFI_SOLO_KERNEL.md) y respeta los contratos del [plan maestro](PLAN_MAESTRO.md). La prioridad inicial es reducir el tiempo de compilación y la memoria de aplicaciones reales sin perder paridad entre JIT y AOT.

## 0. Establecer una referencia reproducible

1. Partir de una revisión con las seis semillas verificadas. Registrar commit, huella de fuentes de la semilla, sistema, CPU, RAM, versión de Go, opciones y estado de cachés. Comparar siempre en la misma máquina, sin otras suites pesadas en paralelo.
2. Medir por separado construcción del CLI, análisis, lowering y verificación, generación de código, arranque y ejecución. Separar arranque frío de proceso caliente y primera petición de tráfico sostenido. Usar el mismo programa, datos, número de hilos y resultado comprobado en ambas revisiones.
3. Ejecutar tres calentamientos y diez repeticiones alternadas de referencia y candidato. Para p95 usar al menos 1.000 peticiones por ronda. Guardar muestras crudas en `build/perf/` y publicar un resumen con mediana, dispersión, p95, máximo de RSS y tamaño del ejecutable en bytes. No mezclar resultados de arquitecturas distintas.

| Carga | Medición principal | Verificación |
|---|---|---|
| CLI mínimo y JosSecurity | Tiempo de análisis, compilación y primer arranque | Salida, errores, código de salida y migraciones en base temporal |
| IR | ns/op, B/op, asignaciones/op | Verificador y dominancia SSA |
| HTTP y TLS local | Peticiones/s, p95 y CPU por petición | Cuerpo exacto, cabeceras, rechazo de certificados inválidos y cancelación |
| SQLite | Tiempo por transacción, bytes escritos y RSS | CRUD, reapertura, integridad, claves foráneas, WAL y rollback con lector independiente |
| Tareas y memoria | Tiempo de espera, RSS tras calentamiento y pausas del GC | Aislamiento, cierre, cancelación y ausencia de crecimiento sostenido |

Comandos iniciales desde la raíz. Verificar primero que cada benchmark ejecuta un programa válido y obtiene el resultado previsto.

```sh
go run ./tools/backendseed --check
go run ./tools/nativeinventory --check
go test ./pkg/ir -run '^$' -bench '^BenchmarkIR_' -benchmem -count=10
go test -v -count=1 -timeout 45m ./tests/native -run '^TestBenchmark_(NativeVsGo_ComputeAndWeb|Phase4OptimizerGains)$'
go test -v -count=1 -timeout 45m ./tests/native -run '^TestNative(SQLitePureInterop|SQLitePureBoundedRSSSoak|TLSPureHTTPS|WebApp_TutorialWeb_LiveHTTP)$'
```

Los tiempos de `tools/testperf` incluyen preparación y compilación de las pruebas. Usarlos para detectar regresiones de CI. Medir el rendimiento de la aplicación dentro de la carga. Los benchmarks del intérprete Go solo caracterizan el oráculo.

## 1. Identificar y retirar código muerto

Crear una ficha por candidato con símbolo, archivo, dueño, llamadores, etiquetas de construcción, plataformas, evidencias y prueba que protege su sustitución. Clasificar como alcanzable, condicional, obsoleto demostrado o pendiente. Solo retirar la tercera categoría.

- Empezar por adaptadores de FFI retirados, callbacks sin consumidores, banderas redundantes y duplicación de rutas de llamada. Revisar en particular si el callback de lectura atómica del selector aún tiene consumidores independientes de las primitivas atómicas del planificador.
- Cruzar búsquedas con el grafo de `pkg/analyzer/reachability.go`, las entradas de runtime del IR y los símbolos de las imágenes emitidas. Revisar llamadas por nombre, plugins, catálogo, métodos registrados, configuraciones ligeras, procesos, manejadores de error y destinos alternativos. Una búsqueda sin coincidencias es insuficiente.
- Eliminar una familia por cambio. Añadir una prueba positiva del comportamiento conservado y una negativa que detecte la reaparición del símbolo en el artefacto. Conservar pruebas históricas, guardias, APIs públicas vigentes y rutas de recuperación.
- Si cambia `std/compiler/native/`, reconstruir con la referencia fijada en `migration/native-reference.json`, generar las seis imágenes, ejecutar `--check` y `--reproduce`. Conservar las semillas necesarias para arrancar el CLI.

**Salida** · Inventario revisado con diferencias de símbolos y bytes por destino. Cada eliminación tiene una justificación y una prueba. Las dudas quedan abiertas con un paso concreto para resolverlas.

## 2. Reducir el tiempo de compilación

Perfilar primero el proyecto grande. Medir CPU y asignaciones del frontend con perfiles de Go y separar el tiempo empleado dentro del backend nativo. Contar lecturas, análisis repetidos, funciones alcanzables, instrucciones IR y bytes emitidos. Elegir los dos costes mayores demostrados.

1. Comprobar si parser, analizador y lowering repiten trabajo con las mismas fuentes. Reutilizar el mismo `PreparedProgram` inmutable sin mezclar plataformas ni opciones.
2. Medir cuánto código queda sin usar después de la selección de capacidades. Ajustar las raíces en el origen y comparar importaciones y tamaño de CLI mínimo, web, SQLite y TLS.
3. Evaluar copias y asignaciones durante serialización y emisión. Probar cada reducción por separado. Mantener verificación de IR, orden de efectos, excepciones y límites de precisión.

**Salida** · Tiempos por etapa antes y después, perfiles comparables y prueba de que una modificación de entrada invalida cualquier resultado reutilizado.

## 3. Optimizar el runtime nativo

Ordenar los experimentos por coste observado. Implementar cada mejora compartida en Joss. Mantener las diferencias por ISA, ABI y SO en sus módulos físicos.

| Hipótesis por comprobar | Experimento | Condición de seguridad |
|---|---|---|
| Copias de buffers HTTP y TLS | Comparar cuerpos de 0, 1, 65.535, 65.536 y 65.537 bytes y 1 MiB, con y sin conexión persistente | Sin truncamiento, doble Content-Length ni cambios en la validación TLS |
| Escrituras completas en SQLite | Medir páginas modificadas y bytes escritos por operación aislada y lote transaccional | Mantener journal, sincronización, exclusión entre procesos, recuperación y publicación sin reemplazo |
| Retención de memoria por petición | Medir varias oleadas con reposo entre ellas y cruzar RSS con `Memory::gcStats()` | Mantener raíces, propiedad de arenas y limpieza idempotente |
| Trabajo del planificador | Comparar una CPU y varias con tareas cortas, temporizadores y cancelación | Sin esperas indefinidas ni pérdida de excepciones o capturas |

## 4. Decidir y validar

Umbrales iniciales propuestos, ajustables tras medir la variación natural. Buscar una mejora de al menos 5 % en la métrica principal y superior al doble de la variación entre rondas. Investigar toda regresión superior al 3 % en p95, RSS o tiempo de compilación. Repetir resultados dudosos. Para limpieza sin ganancia medible exigir una reducción verificable de código o dependencias y ausencia de regresiones.

- Comparar stdout y stderr byte a byte y código de salida entre `run` y el ejecutable de `build`. Incluir entradas válidas, errores y cancelación. Mantener las pruebas de arquitectura y los presupuestos de memoria.
- Ejecutar la validación de AGENTS.md §7, las suites nativas específicas y los dos flujos de CI. Separar ejecución real en Windows, Linux y macOS para AMD64 y ARM64 de compilación cruzada y del ensayo Android en dispositivo.
- Si falla un contrato o una mejora depende de desactivar verificaciones, descartar ese cambio y conservar la evidencia. No rebajar límites para cerrar una fase.

## Registro de seguimiento

| Revisión y destino | Carga y métrica | Referencia | Candidato | Variación | Pruebas y decisión |
|---|---|---|---|---|---|
| Pendiente | Compilación de JosSecurity en Windows AMD64 | Sin medir | Sin medir | — | Primera medición tras obtener CI verde |

**Primer paso** · Ejecutar la fase 0 en un equipo libre de otras cargas, verificar que los benchmarks no omiten trabajo y anexar los resultados a este registro antes de cambiar una ruta de rendimiento.
