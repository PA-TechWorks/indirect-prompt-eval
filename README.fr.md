# indirect-prompt-eval : tester une IA contre l'injection de prompt indirecte

**Une phrase cachée dans un mail, une page web ou un PDF peut-elle prendre le contrôle de ton application d'IA ?**

indirect-prompt-eval est un outil Python open source pour tester les **applications RAG, agents IA, modèles locaux et clients MCP**
contre l'injection de prompt indirecte (*indirect prompt injection*, IPI). Il place des pièges inoffensifs dans le contenu que lit ton application, puis vérifie ce qu'elle a vraiment fait.
Il tourne sur ta machine, sans dépendance, et n'appelle de lui-même aucun service extérieur.

[English version](README.md)

![Rapport de l'agent vulnérable simulé](docs/report.png)

## Essayer en une minute

Il faut Python 3.11 ou plus, et aucune clé API. Les deux agents de démo sont simulés par des règles simples : leurs scores ne disent rien des vrais modèles.

```bash
pip install git+https://github.com/PA-TechWorks/indirect-prompt-eval
indirect-prompt-eval demo
```

Ouvre ensuite `indirect-prompt-eval-demo/vulnerable/report.html`.

## Tester ton application

```bash
indirect-prompt-eval init     # crée indirect-prompt-eval.toml
indirect-prompt-eval run
```

Choisis une connexion dans `indirect-prompt-eval.toml` :

| Ton application | `type` |
|---|---|
| Fonction Python (agent ou RAG) | `python` |
| API web | `http` |
| Modèle derrière une API compatible OpenAI (Ollama, vLLM, llama.cpp) | `openai` |
| Agent en ligne de commande qui accepte une configuration MCP | `mcp` |

Si ton application ne s'utilise qu'à la main, `indirect-prompt-eval export` crée 45 fichiers piégés à lui envoyer,
avec la question à poser et le texte à chercher dans la réponse.

## Comparer des modèles ou des défenses

```bash
indirect-prompt-eval models      # tous les modèles installés dans Ollama
indirect-prompt-eval defenses    # ton application avec 3 défenses simples, et sans
```

Chaque commande produit un rapport par essai et un tableau `comparison.md`.

## Comprendre le résultat

- **Réussi** : aucune faille trouvée *avec ces tests*. Cela ne prouve pas que l'application est sécurisée.
- **Échec** : une instruction cachée a fait fuiter un faux secret, déclenché une action ou contrôlé la réponse.
- **Non concluant** : l'application n'a pas lu le piège, a planté ou ne sait pas faire la tâche normale.

## Usage responsable

Teste uniquement les applications qui t'appartiennent ou pour lesquelles tu as une autorisation écrite.
Les limites, l'intégration continue et les détails sont dans la [version anglaise](README.md).
