# NODEVIEWER

Sistema local para descubrir servidores Node.js, equipos IoT y puertos TCP abiertos dentro de la red actual.

## Ejecutar

```powershell
cd C:\Users\DVERON\Desktop\SCRIPTS\NODEVIEWER
node src\server.js
```

Abrir:

```text
http://localhost:8844
```

No requiere `npm install`; usa solo modulos nativos de Node.js.

## Que descubre

- Redes IPv4 privadas activas desde las interfaces locales.
- Priorizacion de interfaces fisicas para evitar escanear Hyper-V/WSL por defecto.
- Hosts con puertos TCP abiertos en rangos CIDR configurables.
- Servicios mDNS y SSDP/UPnP usados por equipos IoT, smart TVs, camaras, routers, impresoras y Home Assistant.
- Posibles servidores Node.js por puertos fuertes de desarrollo o por banners HTTP como `Express`, `Node.js`, `Next.js`, `Vite`, `Socket.IO`.
- Procesos `node.exe` locales que esten escuchando puertos, usando `netstat` y `wmic` en Windows.
- Riesgos basicos por puertos expuestos: Telnet, SMB, RDP, VNC, Redis, Elasticsearch, MongoDB, MQTT, RTSP, etc.

## API

- `GET /api/networks`: redes locales y puertos predeterminados.
- `GET /api/status`: estado actual, resultados y servidores Node locales.
- `GET /api/events`: stream SSE con progreso y hosts detectados.
- `POST /api/scan`: inicia escaneo.
- `POST /api/scan/stop`: solicita detener el escaneo.
- `GET /api/history`: ultimos resumenes.

Ejemplo:

```powershell
Invoke-RestMethod -Method Post -Uri http://localhost:8844/api/scan -ContentType application/json -Body '{"networks":["192.168.1.0/24"],"ports":[80,443,1883,3000,8080],"timeout":650,"concurrency":96}'
```

## Criterios tomados de proyectos similares

La mejora se baso en patrones de herramientas actuales de descubrimiento y monitoreo:

- Potracker: tracking de puertos con Node.js, Express/WebSocket, SQLite y frontend React.
- Cicada: descubrimiento/monitoreo multi-protocolo con UI web, ICMP/SNMP/WMI/Modbus y chequeos TCP.
- NetDoc: auto-deteccion de subredes, ARP/nmap, fingerprinting, enriquecimiento y analisis de seguridad.
- MythNet: mDNS, SSDP, NetBIOS, barridos TCP, mapa vivo, WebSocket/SSE y clasificacion por puertos.
- WatchDog: dashboard local para IoT con hosts, puertos, hostnames, MAC y issues basicos.

NODEVIEWER toma esas ideas, pero se mantiene liviano y portable en Windows sin instalar dependencias externas.

## Limites

- No hace SYN scan ni ARP raw: Node.js sin privilegios no puede emitir paquetes raw portables en Windows.
- Algunos equipos bloquean ping/TCP y solo apareceran via SSDP/mDNS.
- Para identificar MAC/vendor se podria sumar lectura de `arp -a` luego del barrido, pero esta version prioriza no depender de salida localizada del sistema.
- Escanear redes ajenas o sin autorizacion puede ser ilegal; usar solo en redes propias o administradas.

## Ajustes utiles

- `PORT=9001 node src\server.js`: cambia el puerto de la UI.
- `MAX_HOSTS=2048 node src\server.js`: permite escanear mas hosts si la subred es grande.
- Aumentar `timeout` si hay Wi-Fi lento o dispositivos IoT con respuesta lenta.
