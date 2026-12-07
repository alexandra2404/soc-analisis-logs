# Informe de incidente: acceso SSH no autorizado

Servidor: Metasploitable 2 (laboratorio)
Fecha: 4 de junio de 2026
Analista: Carmen Vasquez

## Resumen

El 4 de junio el servidor recibió un escaneo de puertos, una enumeración de la web y un ataque de fuerza bruta por SSH. El atacante consiguió entrar con la cuenta `msfadmin`. Lo detecté revisando los logs y después se contuvo el sistema.

## Qué analicé

Revisé `/var/log/auth.log`, `/var/log/syslog` y `/var/log/apache2/access.log` con `grep` y `tail`, y pasé el `auth.log` por un script de Python. Se ve el patrón típico: primero reconocimiento, luego fuerza bruta y al final el acceso.

## Cronología

- 11:03:41: primeros intentos SSH con usuarios que no existen (admin, test, usuario) desde 192.168.56.1.
- 11:12:14: aparecen en Apache errores 404 con la firma de Nmap.
- 11:38:45: login SSH correcto con `msfadmin` desde 192.168.56.1.
- 12:05:43: detecto el incidente y empiezo el análisis.

## Evidencias

1. 15 intentos de autenticación fallidos en `auth.log` desde 192.168.56.1.
2. Las alertas del script de Python con los usuarios inválidos.
3. Las peticiones 404 de Nmap Scripting Engine en el log de Apache.
4. La línea `Accepted password for msfadmin from 192.168.56.1`, que confirma el acceso.

## Clasificación

El hallazgo principal es el login correcto después de varios fallos. Es un acceso no autorizado, con severidad crítica, y hay que responder de inmediato.

El escaneo de puertos y la enumeración de directorios son reconocimiento. Tienen severidad media-baja y se pueden atender en 12-24 horas.

## Recomendaciones

1. Desactivar en `/etc/ssh/sshd_config` el login con contraseña y obligar a usar solo claves pública y privada, para que un ataque de fuerza bruta no vuelva a tener éxito.
2. Bajar `MaxAuthTries` en la configuración de SSH a unos 3 intentos por conexión, para que la conexión se corte si alguien intenta adivinar la contraseña varias veces.
3. Cambiar el puerto 22 por un puerto alto aleatorio, para que los escaneos rápidos de Nmap no identifiquen el servicio de forma inmediata.
