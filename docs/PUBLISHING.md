Publicar bash-mcp en PyPI
==========================

Este repo publica en PyPI con **trusted publishing**: el job de GitHub Actions
se identifica ante PyPI con un token OIDC de vida corta y **no hay ningun API
token almacenado** ni en el repositorio ni en tu maquina.

El flujo es siempre el mismo:

    tag vX.Y.Z  ->  release publicada  ->  CI verde  ->  publish workflow
    ->  sdist + wheel en PyPI

Prerrequisitos
--------------

* Una cuenta en https://pypi.org/ con **2FA activado** (PyPI lo exige para
  cualquier accion de gestion o de subida desde 2024).
* Una cuenta en https://test.pypi.org/ con 2FA. Es una base de datos
  **separada**: las credenciales de PyPI no sirven en TestPyPI.
* Los environments de GitHub `pypi` y `testpypi` existen en el repositorio.

Configuracion inicial (una sola vez por indice)
------------------------------------------------

El proyecto `bash-mcp` todavia no existe en PyPI, asi que se registra un
**publisher pendiente**: una promesa de que la primera subida desde este
workflow puede crearlo.

1. Abre https://pypi.org/manage/account/publishing/
2. En "Add a new pending publisher" elige **GitHub** y rellena:

   | Campo                    | Valor              |
   |--------------------------|--------------------|
   | PyPI Project Name        | `bash-mcp`         |
   | Owner                    | `jesusignaciob`    |
   | Repository name          | `bash-mcp`         |
   | Workflow name            | `publish.yml`      |
   | Environment name         | `pypi`             |

3. Repite lo mismo en https://test.pypi.org/manage/account/publishing/ con
   environment `testpypi`.

Cada campo tiene que coincidir **exactamente**. Si uno se equivoca, PyPI
rechaza la subida con `invalid-publisher` y el job falla.

El publisher pendiente no reserva el nombre: hasta la primera subida, otro
usuario podria registrar `bash-mcp`. Comprueba antes que sigue libre:

    https://pypi.org/project/bash-mcp/     -> 404 = libre
    https://test.pypi.org/project/bash-mcp/ -> 404 = libre

Publicar
--------

La version se publica cuando el workflow `Publish` se dispara, y el job de
build comprueba que la version de `pyproject.toml` coincide con la del tag
antes de construir nada.

* **Desde el release**: publica un release de GitHub con el tag `vX.Y.Z` y el
  job `publish-pypi` sube a PyPI.
* **A mano**: en la pestana Actions, *Publish* -> *Run workflow*, elige el
  indice (`testpypi` o `pypi`) y opcionalmente la version esperada.

En los dos casos se sube el sdist y el wheel, firmados con attestations
PEP 740: PyPI muestra la procedencia de cada fichero.

Reconstruir el release
----------------------

El tag se puede mover si hace falta (por ejemplo, para que apunte a un commit
con CI verde):

    git tag -f v1.0.0 <commit>
    git push --force origin v1.0.0

El workflow de publicacion ya tiene la guarda de version, asi que un tag
desalineado falla el job en vez de subir un artefacto equivocado.

Diagnostico
-----------

| Sintoma                                  | Causa y arreglo                                                        |
|------------------------------------------|------------------------------------------------------------------------|
| `invalid-publisher`                      | Owner, repo, nombre de workflow o environment no coinciden.              |
| `Trusted publishing failed`              | El job no tiene `id-token: write`, o falta registrar el publisher.      |
| `No OIDC token discovered`               | El job no corre en GitHub Actions (OIDC solo existe ahi).               |
| `403 Forbidden` al subir                 | El nombre `bash-mcp` ya esta tomado.                                    |
| `400 File already exists`                | Esa version ya se subio. Sube una version nueva.                        |
| `The name X is already in use`           | Otro usuario registro el nombre primero.                                |
