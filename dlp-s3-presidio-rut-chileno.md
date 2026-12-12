# Detección de datos personales (DLP) en Amazon S3 con Microsoft Presidio y validación de RUT chileno

**Tipo:** Artículo técnico · Seguridad en la nube / Prevención de fuga de datos (DLP)
**Stack:** AWS Lambda (contenedor), S3, DynamoDB, EventBridge, SNS, Python, Microsoft Presidio, spaCy
**Nivel:** Intermedio
**Marco normativo:** Ley 21.719 (protección de datos personales, Chile)

---

## Resumen

Diseñé e implementé un escáner DLP serverless que revisa buckets de Amazon S3 en busca de datos personales (PII), con soporte para el **RUT chileno** validado por dígito verificador. Clasifica cada hallazgo por severidad, lo guarda en DynamoDB para un dashboard SOC y envía una alerta por SNS cuando encuentra PII sensible en un bucket público.

La solución usa herramientas open source y no tiene costo de licencia. Esto la hace una alternativa a Amazon Macie para organizaciones que necesitan un alcance dirigido y control del gasto.

## Problema

Una organización con decenas de terabytes en S3 necesita saber **dónde hay datos personales** y **si están expuestos**. Hay tres dificultades:

1. **Costo.** Escanear todo el almacenamiento con un servicio administrado puede ser caro, y la mayor parte de los datos no contiene PII.
2. **Datos locales.** Los detectores genéricos no reconocen el RUT chileno. Un RUT es solo una secuencia de dígitos con guion, y se confunde con otros números.
3. **Documentos, no solo texto.** Los datos personales suelen estar en contratos PDF, planillas Excel y documentos Word, no en archivos `.txt`.

## Arquitectura

```
EventBridge (cron diario)
        │
        ▼
Lambda (imagen de contenedor)
  ├─ Lista objetos de un conjunto DIRIGIDO de buckets
  ├─ Extrae texto (txt/csv/json/log + PDF/DOCX/XLSX)
  ├─ Analiza con Presidio + reconocedor de RUT
  └─ Clasifica severidad según exposición pública
        │
        ├──► DynamoDB  (LATEST / HISTORY con TTL) ──► Dashboard SOC
        └──► SNS       (solo hallazgos críticos)
```

**Decisiones de diseño:**

| Decisión | Motivo |
|----------|--------|
| Alcance dirigido (lista de buckets) | Controla el costo y el tiempo. Se escanean solo buckets con datos de personas. |
| Imagen de contenedor, no ZIP | Presidio con spaCy y un modelo NER supera el límite de 250 MB de un paquete ZIP de Lambda. Las imágenes admiten hasta 10 GB. |
| Topes por objeto y por bucket | Acotan el gasto y evitan timeouts (200 objetos por bucket, 2 MB por texto, 20 MB por documento). |
| DynamoDB con patrón `LATEST` / `HISTORY` y TTL | Muestra el estado actual en el dashboard y conserva 90 días de tendencia sin administrar retención. |

## El reconocedor de RUT

Un patrón regex solo produce falsos positivos. La solución es combinar el patrón con la **validación del dígito verificador (módulo 11)**.

### Algoritmo

1. Quitar puntos y guion. Separar el cuerpo del dígito verificador (DV).
2. Recorrer el cuerpo de derecha a izquierda, multiplicando cada dígito por la serie cíclica 2, 3, 4, 5, 6, 7.
3. Sumar los productos y calcular `11 - (suma % 11)`.
4. Si el resultado es 11, el DV es `0`. Si es 10, el DV es `K`. En otro caso, es el propio número.

```python
import re

def rut_is_valid(raw: str) -> bool:
    cleaned = re.sub(r"[^0-9kK]", "", raw).upper()
    if len(cleaned) < 2:
        return False

    body, dv = cleaned[:-1], cleaned[-1]
    if not body.isdigit():
        return False

    suma, factor = 0, 2
    for digit in reversed(body):
        suma += int(digit) * factor
        factor = 2 if factor == 7 else factor + 1

    resto = 11 - (suma % 11)
    expected = "0" if resto == 11 else "K" if resto == 10 else str(resto)
    return dv == expected
```

### Integración con Presidio

Presidio permite crear un `PatternRecognizer` personalizado y sobrescribir `validate_result`. Ahí se aplica el checksum después del match de regex:

```python
from presidio_analyzer import Pattern, PatternRecognizer

class ChileanRutRecognizer(PatternRecognizer):
    PATTERNS = [
        Pattern("rut_con_puntos",   r"\b\d{1,2}\.\d{3}\.\d{3}-[\dkK]\b", 0.6),
        Pattern("rut_sin_puntos",   r"\b\d{7,8}-[\dkK]\b",               0.5),
        Pattern("rut_solo_digitos", r"\b\d{8,9}\b",                      0.05),
    ]
    CONTEXT = ["rut", "run", "rol unico", "cedula", "identidad", "carnet"]

    def __init__(self):
        super().__init__(
            supported_entity="CL_RUT",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="es",
        )

    def validate_result(self, pattern_text):
        if rut_is_valid(pattern_text):
            return True      # confirma y sube el score
        if "-" in pattern_text:
            return False     # con guion pero DV inválido: se descarta
        return None          # solo dígitos: no se confirma ni se descarta
```

**Por qué funciona:**

- El patrón con puntos y guion parte con una confianza alta, y el checksum la confirma o descarta.
- El patrón de solo dígitos (8 o 9 caracteres) parte con un score de 0,05. Solo supera el umbral cuando el DV es válido. Así se evita marcar números de teléfono, folios o IDs como RUT.
- La lista `CONTEXT` sube la confianza cuando aparecen palabras como "rut" o "cédula" cerca del número.

### Validación

Probé el algoritmo con RUTs de ejemplo, válidos e inválidos:

| RUT | DV correcto | Resultado |
|-----|-------------|-----------|
| 12.345.678-5 | Sí | Válido |
| 12.345.678-9 | No | Descartado |
| 11.111.111-1 | Sí | Válido |
| 9.876.543-3 | Sí | Válido |
| 7.654.321-6 | Sí | Válido |
| 18.765.432-1 | No | Descartado |

## Clasificación de severidad

Cada tipo de entidad tiene un nivel DLP, y la severidad del hallazgo depende de ese nivel y de si el bucket es público.

| Entidad | Nivel |
|---------|-------|
| `CL_RUT`, `CREDIT_CARD`, `IBAN_CODE` | Alto |
| `EMAIL_ADDRESS`, `PHONE_NUMBER`, `PERSON` | Medio |
| `LOCATION`, `IP_ADDRESS` | Bajo |

| Condición | Severidad |
|-----------|-----------|
| PII de nivel alto en bucket **público** | **Critical** (alerta SNS) |
| PII de nivel alto en bucket privado | High |
| PII de nivel medio | Medium |
| Resto | Low |

**Cómo se determina si un bucket es público.** Primero se consulta `GetPublicAccessBlock`. Si los cuatro bloqueos están activos, el bucket no es público. En otro caso se consulta `GetBucketPolicyStatus` y se usa su campo `IsPublic`.

## Extracción de texto de documentos

| Formato | Librería | Detalle |
|---------|----------|---------|
| PDF | `pypdf` | Extrae por página y corta al superar el tope de texto. |
| DOCX | `python-docx` | Párrafos y tablas. |
| XLSX | `openpyxl` | Modo `read_only`, todas las celdas con valor. |
| Texto plano | decode UTF-8 | Lectura parcial con `Range` para no descargar objetos completos. |

## Alertas y persistencia

- **DynamoDB:** tres registros por ejecución: `LATEST/summary`, `LATEST/findings` y `HISTORY/<fecha>`. Los dos primeros expiran a los 7 días y la historia a los 90.
- **SNS:** solo si hay hallazgos `critical`. El mensaje lista los primeros 20 objetos afectados con su ruta y el detalle de entidades.

## Permisos IAM (mínimo privilegio)

- `s3:ListBucket` y `s3:GetObject` solo sobre los buckets del alcance.
- `s3:GetBucketPublicAccessBlock` y `s3:GetBucketPolicyStatus`.
- `dynamodb:PutItem` solo sobre la tabla de hallazgos.
- `sns:Publish` solo sobre el tópico de alertas.

## Limitaciones y lecciones aprendidas

1. **PDFs escaneados.** `pypdf` solo lee PDFs con texto. Los escaneados requieren OCR (Amazon Textract). Queda como siguiente fase.
2. **Métrica de objetos escaneados.** Revisando el código para este artículo noté que el resumen devuelve `objects_scanned = 0`, porque la cuenta de objetos escaneados no se propaga desde `scan_bucket` hasta `build_summary`. Es un error de métrica, no de detección, y está pendiente de corregir. Lo dejo documentado porque un DLP que no informa su cobertura no permite saber qué tan completo fue el escaneo.
3. **Falsos positivos de `PERSON`.** El NER de spaCy en español genera ruido con nombres propios en textos técnicos. Por eso `PERSON` se clasifica como nivel medio y no dispara alertas críticas.
4. **Alcance dirigido.** Elegir los buckets a partir de un inventario previo mantiene el costo en cero y deja el escaneo completo para una segunda etapa.
5. **Remediación.** El escáner detecta y alerta, pero no corrige. Una mejora natural es aplicar Block Public Access de forma asistida sobre el bucket afectado.

## Mapeo a marcos de referencia

- **Ley 21.719 (Chile):** identificar y clasificar datos personales es el primer paso para cumplir deberes de seguridad y trazabilidad.
- **MITRE ATT&CK:** reduce el riesgo de *Data from Cloud Storage (T1530)*, al detectar PII expuesta antes de que un atacante la recolecte.
- **CIS AWS Foundations:** refuerza los controles sobre acceso público en S3.

## Próximos pasos

- Corregir la métrica `objects_scanned`.
- Integrar los hallazgos críticos en el resumen diario de Security Hub.
- Agregar más identificadores locales (teléfono chileno, números de matrícula).
- OCR con Textract para documentos escaneados.
- Botón de remediación asistida en el dashboard.

## Conclusión

Un escáner DLP útil no necesita una plataforma comercial. Con Presidio, un validador de dígito verificador y una arquitectura serverless de bajo costo se puede detectar PII chilena en S3, priorizar por exposición y alertar al equipo SOC. La parte con más valor es la validación del RUT, porque convierte un patrón de dígitos propenso a falsos positivos en un detector confiable.

---

**Autor:** Frank Jelve · Analista SOC · Seguridad en la nube
**Herramientas:** AWS, Python, Microsoft Presidio, spaCy
