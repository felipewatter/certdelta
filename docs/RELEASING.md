# Publicação do CertDelta

O workflow `ci.yml` valida Python 3.11, 3.12 e 3.13 (Pytest, Ruff, build e pip-audit). O workflow `publish-v0.1.2.yml` publica somente após CI de push para `main` bem-sucedido, verificando o SHA testado, o HEAD remoto e a versão do manifesto. A etapa de publicação utiliza `contents: write`; os testes usam `contents: read`.

O release `v0.1.2` contém wheel, sdist e SHA256SUMS. Nenhuma tag existente é movida. Os scripts de bootstrap são históricos e não se destinam ao repositório já existente. Para futuras versões, atualize a versão e o workflow de publicação de forma coerente e confira todos os checks antes de publicar.

```bash
gh run list -R felipewatter/certdelta --limit 10
gh release view v0.1.2 -R felipewatter/certdelta
```
