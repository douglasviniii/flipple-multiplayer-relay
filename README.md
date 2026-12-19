# Flipple Realtime Relay

Relay UDP minimo para testes do multiplayer Minecraft e servidor WebSocket autoritativo do MineClash.

## Portas

- UDP `30000`: pacotes do tunel
- TCP `30001`: health check em `/health` e WebSocket MineClash em `/mineclash`

## MineClash

O app envia apenas comandos de jogador. Este processo simula a partida no servidor e transmite snapshots para os dois celulares.

Variaveis principais:

```bash
HOST=0.0.0.0
PORT=30000
HEALTH_PORT=30001
MINE_CLASH_PATH=/mineclash
FIRESTORE_DATABASE_ID=bett
FIREBASE_DATABASE_URL=https://delvind.firebaseio.com
```

Para gravar vencedor/premio no Firestore, rode com credenciais Firebase Admin no ambiente da VM.

## Rodar na VM

```bash
cd /opt/flipple-lan-relay
npm install --omit=dev
npm start
```

## Systemd

```bash
sudo cp flipple-lan-relay.service /etc/systemd/system/flipple-lan-relay.service
sudo systemctl daemon-reload
sudo systemctl enable --now flipple-lan-relay
sudo systemctl status flipple-lan-relay
```

## Teste rapido

```bash
curl http://34.39.136.134:30001/health
```
