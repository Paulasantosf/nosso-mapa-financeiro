# Nosso mapa financeiro
Aplicação web com login individual, convites e banco SQLite. Requer hospedagem Python com disco persistente e HTTPS. Não é um site estático: abrir index.html diretamente não funciona. Nenhum dado do painel antigo é importado automaticamente.

## Preparar
Instale Python 3.11+ e execute na pasta:
```
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows: .venv\Scripts\activate
pip install -r requirements.txt
```
Defina SECRET_KEY como segredo aleatório longo (ex.: gere com `python -c "import secrets; print(secrets.token_hex(32))"`). Mantenha o mesmo segredo entre reinícios. Defina DB_PATH para um arquivo em volume persistente privado, por exemplo /data/familia.sqlite3. Nunca publique o banco, o segredo ou backups. O processo precisa de permissão de escrita no diretório do banco.

## Primeiro acesso
Com as mesmas variáveis de ambiente do servidor, execute `flask --app app admin` para gerar um convite de administrador de uso único. No site, escolha Primeiro acesso e cadastre nome, e-mail, senha (mínimo 8 caracteres) e código. O administrador pode criar metas. Para cada familiar, execute `flask --app app invite` e envie o código individualmente. Convites são de uso único. O cadastro não é público. Para revogar acesso, é necessário administrar o banco e invalidar sessões (não há tela de gestão de usuários ou recuperação de senha nesta versão).

## Hospedar
Em um serviço de hospedagem que suporte Python e volume persistente, instale requirements.txt, configure SECRET_KEY e DB_PATH como variáveis secretas e inicie com `gunicorn --bind 0.0.0.0:$PORT app:app` (Linux). Ative HTTPS e compartilhe o endereço fornecido pelo serviço. Use uma única instância com o mesmo volume persistente; não use disco efêmero. Não há link público criado automaticamente. Para testar localmente, defina LOCAL_DEV=1 e SECRET_KEY e execute `python app.py`; acesse http://127.0.0.1:5000. LOCAL_DEV deve ficar desativado em produção.

## Visibilidade
Contas da casa, metas e contribuições às metas são compartilhadas com todos os membros cadastrados. Entradas, gastos pessoais, cartões e parcelas são retornados somente ao titular pelo servidor. Cobranças são visíveis a quem envia e recebe. O operador da hospedagem e quem tiver acesso ao banco podem ler os dados; não há criptografia de ponta a ponta. O banco não é criptografado pela aplicação. Use senhas fortes e backups protegidos. Não há recuperação de senha, auditoria ou gestão de membros pela interface. Faça testes com contas fictícias antes de usar dados reais. Esta versão inicial precisa de revisão e testes de segurança antes de uso com dados financeiros reais.
