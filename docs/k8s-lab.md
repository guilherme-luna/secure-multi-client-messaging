# Lab: o servidor de mensageria no Kubernetes

Roda o mesmo servidor do `docker-compose.yml` num cluster Kubernetes local com [kind](https://kind.sigs.k8s.io/). É laboratório de estudo: cluster local, uma réplica, não é produção.

| Compose | Kubernetes |
|---|---|
| `services.server` | `Deployment` (`k8s/deployment.yaml`) |
| `ports: 9000:9000` | `Service` ClusterIP + `kubectl port-forward` |
| bind mount `./certs` | `Secret` `server-certs`, montado só para leitura |
| variáveis do `.env` | `env:` no Deployment |

## Etapa 1: subir o servidor

Pré-requisitos: Docker Desktop rodando, `kubectl` (já vem com o Docker Desktop) e kind:

```powershell
winget install Kubernetes.kind
```

Certificado do servidor (se ainda não existir em `certs/`):

```powershell
python -m scripts.gen_cert
```

Cluster, imagem e Secret:

```powershell
kind create cluster --name lab
docker build -t mensageria:dev .
kind load docker-image mensageria:dev --name lab

kubectl apply -f k8s/namespace.yaml
kubectl create secret generic server-certs -n mensageria `
  --from-file=server.key=certs/server.key `
  --from-file=server.crt=certs/public/server.crt
kubectl apply -f k8s/
```

Conferir:

```powershell
kubectl get pods -n mensageria -o wide
kubectl describe pod -n mensageria -l app=mensageria-server
kubectl logs -n mensageria deploy/mensageria-server
```

Conversar pelo cluster (um terminal para o túnel, um para cada cliente):

```powershell
kubectl port-forward -n mensageria svc/mensageria-server 9000:9000
python -m client.client --name alice
python -m client.client --name bob
```

O cliente local confia no `certs/public/server.crt`, o mesmo que está no Secret, então o handshake fecha.

Para estudar, responda com a saída na tela: o que é o pod, o deployment, o service e o namespace aqui? O que acontece com o pod se você rodar `kubectl delete pod -n mensageria -l app=mensageria-server`?

## Etapa 2: quebrar de propósito

Um caso por vez; depois de cada um, volte o manifest e rode `kubectl apply -f k8s/` de novo. Para cada caso, anote: sintoma no `get pods`, o que o `describe` e o `logs` mostram, causa e correção.

1. **Secret faltando:** `kubectl delete secret server-certs -n mensageria` e apague o pod. Ele fica em `ContainerCreating` (veja os Events do `describe`).
2. **CrashLoopBackOff:** troque `SERVER_PORT` para `"abc"`. O servidor sai com erro de configuração; use `kubectl logs --previous`.
3. **ImagePullBackOff:** troque a imagem para `mensageria:nao-existe`.
4. **Pending:** em `resources.requests`, coloque `cpu: "64"`.
5. **OOMKilled:** baixe `limits.memory` até o container morrer. Veja `Last State` e o exit code 137 no `describe`.
6. **Service sem endpoint:** troque o `selector` do Service para `app: outro`. Rode `kubectl get endpoints -n mensageria` e tente o port-forward.

## Próximas etapas (a fazer)

- [ ] Etapa 3: job no GitHub Actions que gera a imagem, sobe um kind (`helm/kind-action`) e espera o deployment ficar disponível.
- [ ] Etapa 4: chart Helm com porta, recursos e nível de log como valores.
- [ ] Etapa 5: runbook curto para cada falha da etapa 2.

Limpeza (libera memória):

```powershell
kind delete cluster --name lab
```
