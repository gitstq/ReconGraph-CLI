# Contributing to ReconGraph CLI

Thank you for your interest in contributing to ReconGraph CLI! 🎉

## 📋 How to Contribute

### Reporting Bugs
1. Check if the bug has already been reported in [Issues](https://github.com/gitstq/ReconGraph-CLI/issues)
2. If not, create a new issue with:
   - Clear description of the bug
   - Steps to reproduce
   - Expected vs actual behavior
   - Your environment (OS, Python version)

### Submitting Enhancements
1. Fork the repository
2. Create a feature branch (`git checkout -b feature/your-feature`)
3. Write your code changes
4. Add tests for new functionality
5. Update documentation if needed
6. Commit with conventional commit messages:
   - `feat: add new enricher for X`
   - `fix: resolve DNS resolution timeout issue`
   - `docs: update README installation guide`
   - `refactor: improve graph storage performance`
7. Push and create a Pull Request

### Creating Custom Enrichers
You can extend ReconGraph CLI by creating custom enrichers:

```python
from recongraph_cli.enricher_base import BaseEnricher, EnrichResult
from recongraph_cli.models import Entity, EntityType

class MyCustomEnricher(BaseEnricher):
    @property
    def name(self) -> str:
        return "my-custom"

    @property
    def description(self) -> str:
        return "Description of what this enricher does"

    @property
    def supported_types(self) -> list[EntityType]:
        return [EntityType.DOMAIN]

    def enrich(self, entity: Entity) -> EnrichResult:
        # Your enrichment logic here
        return EnrichResult(
            entities=[],
            relations=[],
            errors=[],
            warnings=[],
            enricher_name=self.name,
        )
```

## 📜 Code Style
- Follow PEP 8
- Use type hints
- Add docstrings to public functions and classes
- Keep functions focused and small

## 🧪 Testing
- Run tests with: `python -m pytest tests/`
- Ensure all tests pass before submitting PR

## 📄 License
By contributing, you agree that your contributions will be licensed under the MIT License.
