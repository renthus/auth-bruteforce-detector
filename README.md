# Auth Brute-Force Detector (SSH & FTP)

<p>
   <img src="http://img.shields.io/static/v1?label=STATUS&message=CONCLU%C3%8DDO&color=GREEN&style=for-the-badge"/>
</p>

### Tópicos

- [Descrição do projeto](#descrição-do-projeto)

- [Funcionalidades](#funcionalidades)

- [Tecnologias utilizadas](#tecnologias-utilizadas)

- [Acesso ao projeto](#acesso-ao-projeto)

- [Abrir e executar o projeto](#abrir-e-executar-o-projeto)

- [Desenvolvedores](#desenvolvedores)

## Descrição do projeto

<p align="justify">
Ferramenta defensiva de Blue Team / SOC em Python puro (sem dependências externas) para detectar ataques de força bruta contra serviços SSH e FTP a partir de logs de autenticação (<code>auth.log</code> / <code>vsftpd.log</code>). Identifica IPs com múltiplas falhas de login, lista os usuários-alvo, classifica a severidade (<code>HIGH</code> / <code>CRITICAL</code>), sugere regras de bloqueio via <code>ufw</code> e exporta relatórios estruturados em JSON.
</p>

## Funcionalidades

:heavy_check_mark: `Detecção de força bruta SSH e FTP:` analisa padrões de `Failed password`, `Invalid user` e `FAIL LOGIN`.

:heavy_check_mark: `Classificação de severidade:` marca IPs suspeitos como `HIGH` ou `CRITICAL` com base no limiar configurável (`--threshold`).

:heavy_check_mark: `Sugestão de mitigação:` gera automaticamente o comando `ufw deny` pronto para resposta rápida.

:heavy_check_mark: `Zero dependências externas e modo --demo:` roda em qualquer ambiente com Python 3 e exporta evidências em `--json`.

## Tecnologias utilizadas
<p>
<img align="center" alt="Renato-Python" height="30" width="40" src="https://raw.githubusercontent.com/devicons/devicon/master/icons/python/python-original.svg">
<img align="center" alt="Renato-Linux" height="30" width="40" src="https://cdn.jsdelivr.net/gh/devicons/devicon/icons/linux/linux-original.svg">
<img align="center" alt="Renato-Git" height="30" width="40" src="https://cdn.jsdelivr.net/gh/devicons/devicon/icons/git/git-original.svg">
</p>

## Acesso ao projeto

Você pode [acessar o código fonte do projeto](https://github.com/renthus/auth-bruteforce-detector).

## Abrir e executar o projeto

```bash
git clone https://github.com/renthus/auth-bruteforce-detector.git
cd auth-bruteforce-detector

# Testar em modo demonstração (offline)
python3 main.py --demo --threshold 5

# Analisar log real de autenticação e exportar JSON
python3 main.py --file /var/log/auth.log --threshold 5 --json bruteforce_report.json
```

## Desenvolvedores
| [<img src="https://avatars.githubusercontent.com/u/49447595?v=4" width=115><br><sub>Renato Maldonado</sub>](https://github.com/renthus)
| :---: |
