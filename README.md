# Análisis de logs y respuesta a incidentes

Práctica de monitorización y detección del módulo de Python y Ciberseguridad. La idea era hacer las dos partes: primero atacar un servidor y después ponerme en el lugar del analista que tiene que darse cuenta de lo que ha pasado mirando los logs.

## Entorno

- VirtualBox, con las dos máquinas en una red host-only.
- Kali Linux: la máquina atacante y desde la que analicé los logs.
- Metasploitable 2 (`192.168.56.102`): el servidor víctima.

## 1. Generar actividad

Primero generé "ruido" contra Metasploitable para que los logs tuvieran contenido.

Varios intentos de SSH con `msfadmin` y contraseñas incorrectas:

![Intentos de SSH con contraseña incorrecta](capturas/01-ssh-fallidos.png)

Intentos con usuarios que no existen (`root`, `admin`, `test` y `usuario`):

![Intentos de SSH con usuarios inexistentes](capturas/02-ssh-usuarios-inexistentes.png)

Y un escaneo de servicios con `nmap -sS -sV`, además de otro a puertos concretos:

![Escaneo de servicios con Nmap](capturas/03-nmap-servicios.png)

![Escaneo de puertos concretos](capturas/03b-nmap-puertos.png)
*`nmap -p 21,22,23,80,3306,1524`: el escaneo a los puertos que más interesaban.*

## 2. Revisar los logs a mano

Me conecté a Metasploitable y busqué en `/var/log/auth.log` los intentos fallidos y los accesos correctos:

```bash
sudo grep 'Failed password' /var/log/auth.log
sudo grep 'Accepted password' /var/log/auth.log
```

![Intentos fallidos en auth.log](capturas/04-auth-failed.png)
*Los intentos fallidos, todos desde mi Kali.*

![Accesos correctos en auth.log](capturas/05-auth-accepted.png)
*Los accesos correctos de `msfadmin`.*

Vi 15 intentos fallidos: 5 de `msfadmin`, 1 de `root`, 3 de `admin`, 3 de `test` y 3 de `usuario`. Las IP de origen eran `192.168.56.1` y `192.168.56.103`, las dos de mi Kali. Los accesos correctos eran todos de `msfadmin`. El que corresponde a este ataque es el del 4 de junio a las 11:38:45, desde `192.168.56.1`.

En el log de Apache miré primero las últimas peticiones:

```bash
sudo cat /var/log/apache2/access.log | tail -30
```

![Últimas peticiones en el log de Apache](capturas/06a-apache-access.png)

Y después filtré los errores:

```bash
sudo grep ' 404 ' /var/log/apache2/access.log | tail -20
sudo grep ' 500 ' /var/log/apache2/access.log | tail -20
```

![Errores 404 en el log de Apache](capturas/06-apache-404.png)
*Rutas como `/phpMyAdmin/themes/` o `/twiki/bin/`, y al final `/nmaplowercheck…` con el user agent "Nmap Scripting Engine".*

![Salida del filtro por 500](capturas/06b-apache-500.png)
*La salida del filtro `' 500 '`.*

Las rutas que daban 404 eran de las que habíamos trabajado en clase, como `/phpMyAdmin/themes/` o `/twiki/bin/`, y también `/sdk`, `/evox/about` y `/nmaplowercheck…`. Al final de las líneas aparecía "Nmap Scripting Engine", lo que confirma que se generaron con el escaneo de Nmap. Cada línea del log tiene la IP, la fecha y hora, la petición HTTP, el código de estado, el tamaño de la respuesta, el referer y el user agent.

## 3. Buscar patrones

Para el escaneo de puertos, las conexiones cortas desde mi Kali en `syslog`:

```bash
sudo grep 'connection' /var/log/syslog | grep '192.168.56.1' | head -20
```

![Conexiones desde Kali en syslog](capturas/07-syslog-conexiones.png)

Y los intentos con usuarios que no existen:

```bash
sudo grep 'Invalid user' /var/log/auth.log | head -20
```

![Usuarios inválidos en auth.log](capturas/08-invalid-user.png)

## 4. Clasificar lo encontrado

| Hallazgo | Tipo | Severidad | Prioridad |
|---|---|---|---|
| Muchos fallos SSH desde la misma IP | Fuerza bruta | Alta | < 4 horas |
| Escaneo de puertos (muchas conexiones cortas) | Reconocimiento | Baja | < 24 horas |
| Intentos con usuarios que no existen | Fuerza bruta | Media | < 12 horas |
| Peticiones web de Nmap Scripting Engine | Enumeración web | Media | < 12 horas |
| Login SSH correcto | Acceso no autorizado | Crítica | Inmediata |

Lo más grave es el inicio de sesión correcto de `msfadmin` a las 11:38:45 desde `192.168.56.1`, porque la barrera de autenticación ya se ha superado. El reconocimiento tiene poco impacto, porque el atacante solo recoge información de fuera, como puertos y servicios, sin entrar en el sistema. En cambio, con un acceso no autorizado ya ha entrado y puede robar información, borrar logs, instalar malware o moverse por la red interna.

## 5. Detección automática con Python

En clase usamos un script de Python que nos dio el profesor, `analisis_logs.py`, que funciona como un SIEM muy sencillo: lee el `auth.log`, cuenta los intentos fallidos por IP y avisa cuando una IP pasa de un umbral. También lista los accesos correctos y los usuarios inválidos.

Primero copié el log de Metasploitable a Kali:

```bash
scp -oHostKeyAlgorithms=+ssh-dss msfadmin@192.168.56.102:/var/log/auth.log ./auth.log
```

![Copia del auth.log con scp](capturas/09-scp-auth-log.png)

Con el umbral por defecto de 5 intentos, saltó la alerta para una IP, `192.168.56.1`:

![Salida del script con las alertas](capturas/10-script-alertas.png)
*Alerta por fuerza bruta, accesos correctos y usuarios inválidos.*

Detectarlo con un script es más rápido, se puede automatizar y no depende de que una persona lea bien cada línea, porque a mano se puede pasar por alto una IP sospechosa.

Después bajé el umbral a 1 para ver cómo cambiaban las alertas:

![Salida del script con umbral 1](capturas/11-script-umbral-1.png)

Un umbral demasiado bajo llena el informe de alertas innecesarias, y uno demasiado alto hace que no aparezcan las que importan, así que se escaparían ataques reales.

## 6. Informe del incidente

Con todo lo anterior redacté el informe del incidente, con resumen, descripción técnica, cronología, evidencias, clasificación y recomendaciones: [informe-incidente.md](informe-incidente.md).

La parte ofensiva de estos ataques está en [pentesting-metasploitable](https://github.com/alexandra2404/pentesting-metasploitable).

Todo esto se hizo en un laboratorio aislado y con fines educativos.
