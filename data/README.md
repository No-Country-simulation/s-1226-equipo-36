# Dataset Sintético — SecureAccess Monitor

Este directorio contiene el generador de datos sintéticos, los logs simulados de infraestructura cloud y el archivo de control (`ground_truth`) calibrados según la **Especificación Técnica de Ciberseguridad v1.1**.

## Estructura de Archivos

* `output/dataset_events.json`: Dataset principal de ingesta. Contiene **2,000 eventos** ordenados cronológicamente con los 8 campos obligatorios del contrato, sin etiquetas ocultas.
* `output/ground_truth.json`: Archivo de validación para pruebas automatizadas (`Vitest`) y auditoría. Contiene las **65 alertas esperadas** correspondientes a los escenarios inyectados.
* `scripts/generate_dataset.py`: Script reproducible en Python (`seed=42`) que construye ambos archivos.
* `raw_csv/`: Respaldos locales en formato CSV (ignorados en Git).

## Esquema y Ejemplos del Contrato

### 1. `dataset_events.json` (Entrada para la API)

| Campo | Tipo | Descripción |
| :--- | :--- | :--- |
| `eventId` | `string` | Identificador secuencial único (`evt-0001` a `evt-2000`). |
| `userId` | `string` | Identificador del usuario simulado. |
| `timestamp` | `string` | Marca de tiempo en formato ISO-8601 UTC. |
| `sourceIp` | `string` | Dirección IPv4 de origen. |
| `location` | `string` | País asociado a la conexión. |
| `resource` | `string` | Servicio o recurso cloud accedido (`dashboard`, `admin-panel`, etc.). |
| `action` | `string` | Operación ejecutada (`LOGIN`, `READ`, `WRITE`). |
| `status` | `string` | Resultado del evento (`SUCCESS` o `FAILED`). |

```json
{
  "eventId": "evt-0001",
  "userId": "user-142",
  "timestamp": "2026-12-01T08:12:44Z",
  "sourceIp": "190.84.210.15",
  "location": "Perú",
  "resource": "dashboard",
  "action": "LOGIN",
  "status": "SUCCESS"
}
```

### 2. `ground_truth.json` (Control de Validación)
En escenarios compuestos por múltiples eventos, el `eventId` registrado corresponde al **evento exacto que cruza el umbral** definido por Ciberseguridad (ej. el 5.º intento fallido en Fuerza Bruta o el 2.º acceso exitoso en Viaje Imposible).

```json
{
  "eventId": "evt-0412",
  "userId": "user-115",
  "expectedScenario": "BRUTE_FORCE",
  "expectedSeverity": "HIGH",
  "description": "5to intento fallido consecutivo en menos de 5 minutos"
}
```

## Composición y Escenarios Simulados

* **Tráfico Legítimo y Casos Borde (1,825 eventos):**
  * Conexiones habituales en horario operativo (`06:00` a `23:59 UTC`) desde ubicación e IP consistentes.
  * **Casos borde (Edge Cases):** Bloques de 4 intentos fallidos consecutivos (umbral = 5) y cambios de país con 4 horas de separación (umbral < 2h) para validar ausencia de falsos positivos.
* **Escenarios de Riesgo Inyectados (65 incidentes / 175 eventos asociados):**
  1. `UNUSUAL_HOURS` (**20 casos — MEDIUM**): Autenticaciones `LOGIN SUCCESS` en franja restringida (`00:00` a `05:59 UTC`).
  2. `BRUTE_FORCE` (**15 casos — HIGH**): $\ge 5$ eventos `LOGIN FAILED` en $\le 300\text{ segundos}$.
  3. `IMPOSSIBLE_TRAVEL` (**15 casos — HIGH**): Dos eventos `LOGIN SUCCESS` desde países distintos en $< 7200\text{ segundos}$.
  4. `ANOMALOUS_CREDENTIALS` (**15 casos — HIGH**): $\ge 3$ direcciones IP distintas en $24\text{ horas}$ acompañadas de acceso a `admin-panel`.

## Cómo ejecutar el generador

Desde la raíz del repositorio:

```bash
pip install -r data/requirements.txt
python data/scripts/generate_dataset.py
```

Para generar un volumen mayor de pruebas de estrés localmente (ej. 50,000 eventos):

```bash
python data/scripts/generate_dataset.py --rows 50000
```
