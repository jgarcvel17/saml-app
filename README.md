# Documentación del Proyecto: SAML 2.0 + Microsoft Entra ID

> Documentación técnica de la aplicación dockerizada Flask/SAML.  
> Incluye diagramas del protocolo, guía de integración con Entra ID y referencia de la implementación.

---

## Índice

1. [El protocolo SAML 2.0 — Conceptos fundamentales](#1-el-protocolo-saml-20--conceptos-fundamentales)
2. [Los actores del ecosistema SAML](#2-los-actores-del-ecosistema-saml)
3. [Flujo SP-Initiated SSO (el que implementamos)](#3-flujo-sp-initiated-sso)
4. [Flujo IdP-Initiated SSO](#4-flujo-idp-initiated-sso)
5. [Single Log-Out (SLO)](#5-single-log-out-slo)
6. [Estructura interna de los mensajes SAML](#6-estructura-interna-de-los-mensajes-saml)
7. [Integración con Microsoft Entra ID — Guía paso a paso](#7-integración-con-microsoft-entra-id)
8. [Arquitectura de la aplicación](#8-arquitectura-de-la-aplicación)
9. [Referencia de endpoints](#9-referencia-de-endpoints)

---

## 1. El protocolo SAML 2.0 — Conceptos fundamentales

**SAML** (Security Assertion Markup Language) es un estándar abierto de **OASIS** (aprobado en marzo de 2005) que define cómo intercambiar información de autenticación y autorización entre partes distintas usando **XML firmado digitalmente**.

En lugar de que cada aplicación gestione contraseñas, SAML delega la autenticación a un **Proveedor de Identidad** centralizado (en nuestro caso, Microsoft Entra ID). La aplicación solo recibe una **Assertion** (afirmación firmada) que certifica que el usuario ha sido autenticado correctamente.

### Conceptos clave

| Término | Definición |
|---------|-----------|
| **Principal** | El usuario final que quiere acceder a un recurso |
| **Service Provider (SP)** | La aplicación que ofrece el servicio (nuestra app Flask) |
| **Identity Provider (IdP)** | Quién autentica al usuario (Microsoft Entra ID) |
| **Assertion** | Documento XML firmado que contiene la identidad del usuario |
| **SAMLRequest** | Mensaje XML que el SP envía al IdP para iniciar el SSO |
| **SAMLResponse** | Mensaje XML que el IdP devuelve al SP con la Assertion |
| **ACS URL** | *Assertion Consumer Service URL* — endpoint del SP que recibe el SAMLResponse |
| **Entity ID** | Identificador único del SP o del IdP (normalmente una URL) |
| **Binding** | Mecanismo HTTP usado para transportar los mensajes SAML (Redirect / POST) |
| **Relay State** | URL original que el SP guarda para redirigir al usuario tras el login |

---

## 2. Los actores del ecosistema SAML

```mermaid
graph TB
    subgraph "Ecosistema SAML 2.0"
        P["👤 Principal\n(Usuario Final)\n\nTiene credenciales\nalmacenadas en el IdP"]

        subgraph SP["🖥️ Service Provider (SP)\nnuestra app Flask en Docker"]
            SP1["Pantalla de login\n/"]
            SP2["Inicio SSO\n/login"]
            SP3["Assertion Consumer\n/saml/acs"]
            SP4["Metadata\n/saml/metadata"]
            SP5["Single Logout\n/saml/slo"]
            SP6["Dashboard protegido\n/dashboard"]
        end

        subgraph IdP["☁️ Identity Provider (IdP)\nMicrosoft Entra ID"]
            IDP1["SSO Service\nlogin.microsoftonline.com"]
            IDP2["SLO Service"]
            IDP3["Certificate & Metadata\nfederationmetadata.xml"]
        end

        P -->|"1. Accede a la app"| SP1
        SP2 -->|"2. SAMLRequest (Redirect)"| IDP1
        P -->|"3. Introduce credenciales"| IDP1
        IDP1 -->|"4. SAMLResponse (POST)"| SP3
        SP3 -->|"5. Sesión creada"| SP6
        P -->|"6. Accede al recurso"| SP6
    end

    style SP fill:#0d1b4b,stroke:#0078d4,color:#fff
    style IdP fill:#1a0838,stroke:#7c3aed,color:#fff
    style P fill:#0a2540,stroke:#50e6ff,color:#fff
```

### Responsabilidades de cada actor

```mermaid
mindmap
  root((SAML 2.0))
    Principal
      Inicia la navegación
      Introduce credenciales en el IdP
      Transporta mensajes via navegador
    Service Provider SP
      Genera SAMLRequest
      Valida firma del SAMLResponse
      Extrae atributos del usuario
      Gestiona sesión local
      Expone metadata XML
    Identity Provider IdP
      Autentica al usuario
      Genera SAMLResponse firmado
      Firma con certificado X.509
      Expone metadata y certs
      Gestiona sesiones SSO globales
```

---

## 3. Flujo SP-Initiated SSO

> Este es el flujo implementado en la aplicación. Se activa cuando el usuario accede directamente a la app sin sesión previa.

```mermaid
sequenceDiagram
    actor U as 👤 Usuario
    participant B as 🌐 Navegador
    participant SP as 🖥️ SP (Flask App)<br/>https://localhost:8080
    participant IdP as ☁️ IdP (Entra ID)<br/>login.microsoftonline.com

    Note over U,IdP: ── SP-Initiated SSO Flow ──

    U->>B: Accede a https://localhost:8080

    B->>SP: GET /
    SP-->>B: 302 Redirect → /login
    Note right of SP: No hay sesión activa

    B->>SP: GET /login
    Note right of SP: Genera SAMLRequest XML<br/>Lo codifica en Base64 + URL<br/>Añade RelayState
    SP-->>B: 302 Redirect → Entra ID SSO URL<br/>?SAMLRequest=...&RelayState=...

    B->>IdP: GET /saml2?SAMLRequest=...
    Note right of IdP: Decodifica SAMLRequest<br/>Valida Entity ID del SP<br/>Comprueba ACS URL

    IdP-->>B: 200 OK — Pantalla de login de Entra ID

    U->>B: Introduce usuario y contraseña
    B->>IdP: POST credenciales

    Note right of IdP: Valida credenciales<br/>Genera SAMLResponse XML<br/>Incluye Assertion con UPN<br/>Firma digitalmente con X.509

    IdP-->>B: 200 OK — Auto-submit form POST
    Note right of IdP: HTML con form oculto<br/>que hace POST automático al ACS

    B->>SP: POST /saml/acs<br/>Body: SAMLResponse=...&RelayState=...
    Note right of SP: 1. Decodifica SAMLResponse (Base64→XML)<br/>2. Valida firma digital del IdP<br/>3. Verifica condiciones (NotBefore/NotOnOrAfter)<br/>4. Extrae UPN del Assertion<br/>5. Crea sesión local Flask

    SP-->>B: 302 Redirect → /dashboard
    B->>SP: GET /dashboard
    SP-->>B: 200 OK — Dashboard con UPN del usuario

    Note over U,IdP: ✅ Autenticación completada
```

### ¿Qué hace la app (SP) en cada momento?

| Paso | Acción del SP | Código en `app.py` |
|------|--------------|-------------------|
| `GET /` | Comprueba si hay sesión; redirige a `/login` si no | `index()` |
| `GET /login` | Llama a `auth.login()` → genera SAMLRequest → redirect | `login()` |
| `POST /saml/acs` | Valida SAMLResponse, extrae UPN, crea sesión | `saml_acs()` |
| `GET /dashboard` | Muestra UPN si sesión activa; redirige si no | `dashboard()` |

### ¿Qué hace Entra ID (IdP) en cada momento?

| Paso | Acción del IdP |
|------|---------------|
| Recibe SAMLRequest | Decodifica, valida el Entity ID y el ACS URL registrados |
| Muestra login | Presenta su propia pantalla de autenticación MFA |
| Valida credenciales | Autentica contra el directorio de Entra ID |
| Genera SAMLResponse | Construye XML con `<Assertion>`, añade `UPN`, firma con su certificado privado |
| Devuelve al SP | Hace POST automático al ACS URL con el SAMLResponse en Base64 |

---

## 4. Flujo IdP-Initiated SSO

> El IdP inicia el flujo directamente (sin SAMLRequest previo). Menos común, pero Entra ID lo soporta desde el portal "My Apps".

```mermaid
sequenceDiagram
    actor U as 👤 Usuario
    participant B as 🌐 Navegador
    participant IdP as ☁️ IdP (Entra ID)
    participant SP as 🖥️ SP (Flask App)

    Note over U,SP: ── IdP-Initiated SSO Flow ──

    U->>B: Abre portal "My Apps" de Entra ID
    B->>IdP: Click en la app
    Note right of IdP: Usuario ya autenticado en Entra ID<br/>Genera SAMLResponse directamente<br/>(sin SAMLRequest previo)

    IdP-->>B: 200 OK — Auto-submit form POST
    B->>SP: POST /saml/acs<br/>SAMLResponse=... (sin RelayState)

    Note right of SP: Valida SAMLResponse<br/>No hay SAMLRequest que verificar<br/>Extrae UPN del Assertion
    SP-->>B: 302 Redirect → /dashboard

    Note over U,SP: ✅ Autenticación completada
```

> [!NOTE]
> En IdP-Initiated, el SP recibe un SAMLResponse sin haber enviado un SAMLRequest previo. Esto es válido según SAML 2.0 pero deshabilita la validación de `InResponseTo`. La librería `python3-saml` lo maneja automáticamente.

---

## 5. Single Log-Out (SLO)

> Cierra la sesión tanto en el SP como en el IdP (propagación de logout).

```mermaid
sequenceDiagram
    actor U as 👤 Usuario
    participant B as 🌐 Navegador
    participant SP as 🖥️ SP (Flask App)
    participant IdP as ☁️ IdP (Entra ID)

    Note over U,IdP: ── Single Log-Out (SLO) Flow ──

    U->>B: Click en "Cerrar sesión"
    B->>SP: GET /saml/slo

    Note right of SP: 1. Recupera NameID y SessionIndex de la sesión<br/>2. Borra sesión local Flask<br/>3. Genera LogoutRequest XML<br/>4. Redirige al IdP SLO endpoint

    SP-->>B: 302 Redirect → IdP SLO URL<br/>?SAMLRequest=LogoutRequest...

    B->>IdP: GET SLO URL?SAMLRequest=...
    Note right of IdP: 1. Valida LogoutRequest<br/>2. Invalida sesión SSO global del usuario<br/>3. Genera LogoutResponse

    IdP-->>B: 302 Redirect → SP SLO URL<br/>?SAMLResponse=LogoutResponse...

    B->>SP: GET /saml/slo?SAMLResponse=...
    Note right of SP: Valida LogoutResponse

    SP-->>B: 302 Redirect → /login
    Note over U,IdP: ✅ Sesión cerrada en SP y en IdP
```

> [!TIP]
> El botón "Cerrar sesión" del dashboard llama a `GET /logout` (logout local únicamente). Para propagar el logout al IdP, usa `GET /saml/slo`. Ambas opciones están implementadas.

---

## 6. Estructura interna de los mensajes SAML

### SAMLRequest (generado por el SP)

```xml
<!-- Decodificado de Base64 + descomprimido (deflate) -->
<samlp:AuthnRequest
    xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
    ID="_a1b2c3d4e5f6..."
    Version="2.0"
    IssueInstant="2026-05-30T08:00:00Z"
    Destination="https://login.microsoftonline.com/{tenant-id}/saml2"
    AssertionConsumerServiceURL="https://localhost:8080/saml/acs"
    ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">

    <!-- Quién somos (Entity ID del SP) -->
    <saml:Issuer>https://localhost:8080/saml/metadata</saml:Issuer>

    <!-- Formato del identificador de usuario que pedimos -->
    <samlp:NameIDPolicy
        Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
        AllowCreate="true"/>

</samlp:AuthnRequest>
```

### SAMLResponse (generado por Entra ID)

```xml
<samlp:Response
    xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    ID="_response_id..."
    Version="2.0"
    IssueInstant="2026-05-30T08:00:05Z"
    Destination="https://localhost:8080/saml/acs"
    InResponseTo="_a1b2c3d4e5f6...">

    <!-- Emisor: Entra ID -->
    <saml:Issuer>https://sts.windows.net/{tenant-id}/</saml:Issuer>

    <!-- Estado: éxito -->
    <samlp:Status>
        <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
    </samlp:Status>

    <!-- ══ La Assertion — el corazón del mensaje ══ -->
    <saml:Assertion ID="_assertion_id..." IssueInstant="2026-05-30T08:00:05Z">

        <saml:Issuer>https://sts.windows.net/{tenant-id}/</saml:Issuer>

        <!-- Firma digital RSA-SHA256 del IdP -->
        <ds:Signature>...</ds:Signature>

        <!-- Sujeto: quién es el usuario -->
        <saml:Subject>
            <saml:NameID Format="emailAddress">usuario@empresa.com</saml:NameID>
            <saml:SubjectConfirmation Method="bearer">
                <saml:SubjectConfirmationData
                    NotOnOrAfter="2026-05-30T08:05:05Z"
                    Recipient="https://localhost:8080/saml/acs"
                    InResponseTo="_a1b2c3d4e5f6..."/>
            </saml:SubjectConfirmation>
        </saml:Subject>

        <!-- Condiciones de validez temporal -->
        <saml:Conditions
            NotBefore="2026-05-30T07:55:05Z"
            NotOnOrAfter="2026-05-30T09:00:05Z">
            <saml:AudienceRestriction>
                <saml:Audience>https://localhost:8080/saml/metadata</saml:Audience>
            </saml:AudienceRestriction>
        </saml:Conditions>

        <!-- Atributos del usuario enviados por Entra ID -->
        <saml:AttributeStatement>
            <saml:Attribute
                Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn">
                <saml:AttributeValue>usuario@empresa.com</saml:AttributeValue>
            </saml:Attribute>
        </saml:AttributeStatement>

    </saml:Assertion>
</samlp:Response>
```

### Validaciones que realiza el SP al recibir el SAMLResponse

```mermaid
flowchart TD
    A["📥 Recibe SAMLResponse\n(HTTP POST al /saml/acs)"] --> B["Decodifica Base64"]
    B --> C["Valida StatusCode == Success"]
    C -->|❌ Fallo| E1["❌ Error: IdP rechazó la autenticación"]
    C -->|✅ OK| D["Verifica firma digital\ncon certificado X.509 del IdP"]
    D -->|❌ Firma inválida| E2["❌ Error: Mensaje manipulado"]
    D -->|✅ Firma válida| F["Comprueba Conditions:\nNotBefore / NotOnOrAfter"]
    F -->|❌ Expirado| E3["❌ Error: Token expirado"]
    F -->|✅ Vigente| G["Verifica Audience\n== Entity ID del SP"]
    G -->|❌ No coincide| E4["❌ Error: Assertion no destinada a este SP"]
    G -->|✅ Coincide| H["Verifica InResponseTo\n== ID del SAMLRequest original"]
    H -->|❌ No coincide| E5["❌ Error: Posible replay attack"]
    H -->|✅ Coincide| I["Extrae UPN del\nAttributeStatement"]
    I --> J["✅ Crea sesión Flask\ncon el UPN del usuario"]
    J --> K["Redirige al /dashboard"]

    style A fill:#0d1b4b,stroke:#0078d4,color:#fff
    style J fill:#0a2e1a,stroke:#7fba00,color:#fff
    style K fill:#0a2e1a,stroke:#7fba00,color:#fff
    style E1 fill:#2e0a0a,stroke:#d13438,color:#fff
    style E2 fill:#2e0a0a,stroke:#d13438,color:#fff
    style E3 fill:#2e0a0a,stroke:#d13438,color:#fff
    style E4 fill:#2e0a0a,stroke:#d13438,color:#fff
    style E5 fill:#2e0a0a,stroke:#d13438,color:#fff
```

---

## 7. Integración con Microsoft Entra ID

> [!IMPORTANT]
> Debes completar estos pasos **antes** de ejecutar `docker-compose up`. Necesitas acceso de administrador al portal de Entra ID.

### Paso 1 — Registrar la Enterprise Application

1. Ve a [portal.azure.com](https://portal.azure.com) → **Microsoft Entra ID**
2. Navega a **Enterprise applications** → **New application**
3. Haz clic en **"Create your own application"**
4. Nombre: `SAML Demo App` (o el que prefieras)
5. Selecciona **"Integrate any other application (Non-gallery)"**
6. Clic en **Create**

### Paso 2 — Configurar Single Sign-On SAML

1. En la app creada → **Single sign-on** → Selecciona **SAML**
2. En **Basic SAML Configuration** → Edit:

   | Campo | Valor |
   |-------|-------|
   | **Identifier (Entity ID)** | `https://localhost:8080/saml/metadata` |
   | **Reply URL (ACS URL)** | `https://localhost:8080/saml/acs` |
   | **Sign on URL** | `https://localhost:8080/login` |
   | **Logout URL** | `https://localhost:8080/saml/slo` |

3. Guarda los cambios.

### Paso 3 — Configurar los atributos SAML (UPN)

1. En la sección **Attributes & Claims** → Edit
2. Verifica que existe el claim:
   - **Name**: `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn`
   - **Source attribute**: `user.userprincipalname`
3. Si no existe, haz clic en **Add new claim** y créalo con esos valores.

### Paso 4 — Obtener los datos del IdP

En la sección **SAML Signing Certificate**:
- Descarga el **Certificate (Base64)** → archivo `.cer`
- Copia la **App Federation Metadata URL** (la necesitarás para verificar)
- Anota los valores de:

| Valor a copiar | Dónde encontrarlo |
|---------------|------------------|
| **Tenant ID** | Entra ID → Overview → Tenant ID |
| **Entity ID del IdP** | "Microsoft Entra Identifier" en la config SAML |
| **Login URL (SSO)** | "Login URL" en la config SAML |
| **Certificado Base64** | Descargado en el paso anterior |

### Paso 5 — Asignar usuarios

1. En la app → **Users and groups** → **Add user/group**
2. Añade los usuarios o grupos de Entra ID que podrán autenticarse
3. Guarda

### Paso 6 — Configurar la aplicación

Desde el directorio del proyecto, ejecuta el script interactivo:

```bash
./configure-idp.sh
```

O edita manualmente el archivo `.env` con los valores obtenidos:

```bash
# Ejemplo con valores reales de Entra ID
IDP_ENTITY_ID=https://sts.windows.net/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx/
IDP_SSO_URL=https://login.microsoftonline.com/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx/saml2
IDP_SLO_URL=https://login.microsoftonline.com/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx/saml2
IDP_X509CERT=MIIxxxxxxxx...   # Contenido del .cer sin cabeceras PEM
```

> [!WARNING]
> **Certificado del IdP**: abre el archivo `.cer` descargado con un editor de texto. Copia **solo las líneas entre** `-----BEGIN CERTIFICATE-----` y `-----END CERTIFICATE-----`, **eliminando esas líneas y los saltos de línea**. El resultado debe ser una cadena Base64 continua.

### Paso 7 — Arrancar la aplicación

```bash
# 1. Setup inicial (solo la primera vez)
./setup.sh

# 2. Arrancar contenedores
docker-compose up --build

# 3. Abrir en el navegador
open https://localhost:8080
# Acepta la advertencia del certificado auto-firmado
```

### Paso 8 — Verificar la integración

Tras arrancar, verifica estos endpoints:

```bash
# 1. El SP metadata debe ser XML válido
curl -k https://localhost:8080/saml/metadata

# 2. El login debe redirigir a Entra ID
curl -k -v https://localhost:8080/login 2>&1 | grep "Location:"
# Debe mostrar: Location: https://login.microsoftonline.com/...

# 3. Comprueba los logs del contenedor
docker-compose logs -f app
```

---

## 8. Arquitectura de la aplicación

```mermaid
graph TB
    subgraph "Host (tu máquina)"
        B["🌐 Navegador\nhttps://localhost:8080"]
        ENV[".env\nSecrets & IdP config"]
        CERTS["nginx/certs/\nnginx.crt + nginx.key\n(SSL auto-firmado)"]
    end

    subgraph DC["Docker Compose Network: saml-network"]
        subgraph NGINX["Container: saml-nginx\nnginx:1.27-alpine"]
            N1["HTTPS :8080\nTLS 1.2/1.3"]
            N2["Reverse proxy\nX-Forwarded-Proto: https"]
        end

        subgraph APP["Container: saml-app\npython:3.12-slim"]
            F1["Flask + Gunicorn\n:5000"]
            F2["python3-saml\nSAML SP logic"]
            F3["saml/settings.json\nSP + IdP config"]
        end

        VOL[("Volume: saml-app-sp-certs\nsp.crt + sp.key\n(auto-generados)")]
    end

    subgraph ENTRA["☁️ Microsoft Entra ID"]
        E1["SSO Service\nlogin.microsoftonline.com"]
        E2["X.509 Certificate\nFirma SAMLResponse"]
    end

    B -->|"HTTPS :8080"| N1
    N2 -->|"HTTP :5000\nproxy_pass"| F1
    F1 --> F2
    F2 <--> F3
    F2 <--> VOL
    CERTS -->|"mount :ro"| NGINX
    ENV -->|"env vars"| APP

    B <-->|"SAMLRequest (redirect)\nSAMLResponse (POST)"| ENTRA
    F2 <-->|"Valida cert + URLs\nconfigured in settings.json"| E2

    style DC fill:#080820,stroke:#0078d4,color:#fff
    style NGINX fill:#0d1b3e,stroke:#50e6ff,color:#fff
    style APP fill:#0d1b3e,stroke:#7c3aed,color:#fff
    style ENTRA fill:#1a0838,stroke:#ffb900,color:#fff
```

---

## 9. Referencia de endpoints

| Método | Endpoint | Descripción | Auth requerida |
|--------|----------|-------------|---------------|
| `GET` | `/` | Página principal → redirige a `/login` o `/dashboard` | No |
| `GET` | `/login` | Inicia SP-Initiated SSO → redirect a Entra ID | No |
| `POST` | `/saml/acs` | Assertion Consumer Service — recibe SAMLResponse | No (lo llama el IdP) |
| `GET` | `/saml/metadata` | Devuelve XML metadata del SP | No |
| `GET` | `/saml/slo` | Inicia Single Log-Out propagado al IdP | Sí (sesión SAML) |
| `GET` | `/dashboard` | Dashboard protegido — muestra UPN del usuario | Sí |
| `GET` | `/logout` | Cierra sesión local únicamente (no propaga al IdP) | Sí |

---

## Resumen de archivos del proyecto

```
saml-app/
├── 📄 Dockerfile              # Multi-stage: python3-saml + Gunicorn
├── 📄 docker-compose.yml      # App + Nginx, env vars, named volume
├── 📄 entrypoint.sh           # Genera SP certs + aplica config IdP
├── 📄 setup.sh                # Genera SSL nginx + crea .env
├── 📄 configure-idp.sh        # Asistente interactivo para Entra ID
├── 📄 env.example             # Plantilla de variables de entorno
├── 📄 .gitignore              # Excluye secrets y certs
├── nginx/
│   ├── 📄 nginx.conf          # HTTPS :8080, proxy_pass, TLS 1.3
│   └── certs/                 # Generado por setup.sh (no en git)
└── app/
    ├── 📄 app.py              # Flask: /, /login, /saml/acs, /dashboard...
    ├── 📄 requirements.txt    # Flask, python3-saml, gunicorn
    ├── 📄 update_settings.py  # Inyecta env vars en settings.json
    ├── saml/
    │   ├── 📄 settings.json          # SP + IdP SAML config
    │   ├── 📄 advanced_settings.json # Seguridad: RSA-SHA256, validaciones
    │   └── certs/                    # Generado por entrypoint.sh (no en git)
    ├── templates/
    │   ├── 📄 index.html      # Login page (glassmorphism + dark mode)
    │   ├── 📄 dashboard.html  # Dashboard con UPN del usuario
    │   └── 📄 error.html      # Página de error SAML
    └── static/css/
        └── 📄 styles.css      # Sistema de diseño completo
```
