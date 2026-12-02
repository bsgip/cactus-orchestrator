import pytest
from cactus_schema.runner import ManualActionSchema, ParameterSchema
from cactus_schema.runner import ParameterType as SchemaParameterType
from cactus_test_definitions.client.actions import ACTION_PARAMETER_SCHEMA
from cactus_test_definitions.parameters import ParameterSchema as DefinitionParameterSchema
from cactus_test_definitions.parameters import ParameterType as DefinitionParameterType

from cactus_orchestrator.api.sandbox import (
    MANUAL_ACTION_SCHEMAS,
    PARAMETER_TYPE_MAPPING,
    generate_manual_action_schemas,
    map_parameter_schema,
)


@pytest.mark.parametrize("definition_type", list(DefinitionParameterType))
def test_parameter_type_mapping_is_exhaustive(definition_type: DefinitionParameterType):
    """If cactus-test-definitions adds a new ParameterType - this will fail until a mapping is decided upon"""
    assert definition_type in PARAMETER_TYPE_MAPPING


@pytest.mark.parametrize(
    "schema, expected",
    [
        (
            DefinitionParameterSchema(True, DefinitionParameterType.String),
            ParameterSchema(SchemaParameterType.String, True, False),
        ),
        (
            DefinitionParameterSchema(False, DefinitionParameterType.ListString),
            ParameterSchema(SchemaParameterType.String, False, True),
        ),
        (
            DefinitionParameterSchema(False, DefinitionParameterType.Float),
            ParameterSchema(SchemaParameterType.Number, False, False),
        ),
        (
            DefinitionParameterSchema(True, DefinitionParameterType.ListInteger),
            ParameterSchema(SchemaParameterType.Number, True, True),
        ),
        (
            DefinitionParameterSchema(False, DefinitionParameterType.Boolean),
            ParameterSchema(SchemaParameterType.Boolean, False, False),
        ),
        (
            DefinitionParameterSchema(True, DefinitionParameterType.DateTime),
            ParameterSchema(SchemaParameterType.DateTime, True, False),
        ),
        (DefinitionParameterSchema(True, DefinitionParameterType.ReadingTypeValues), None),
    ],
)
def test_map_parameter_schema(schema: DefinitionParameterSchema, expected: ParameterSchema | None):
    assert map_parameter_schema(schema) == expected


def test_generate_manual_action_schemas_excludes_unmappable():
    actual = generate_manual_action_schemas(
        {
            "b-action": {"x": DefinitionParameterSchema(True, DefinitionParameterType.Integer)},
            "c-action": {
                "x": DefinitionParameterSchema(True, DefinitionParameterType.Integer),
                "y": DefinitionParameterSchema(True, DefinitionParameterType.ReadingTypeValues),
            },
            "a-action": {},
        }
    )
    assert actual == [
        ManualActionSchema(action_id="a-action", parameter_schema={}),
        ManualActionSchema(
            action_id="b-action", parameter_schema={"x": ParameterSchema(SchemaParameterType.Number, True, False)}
        ),
    ]


def test_manual_action_schemas_cover_all_actions():
    """Every action currently defined should be available (none currently use an unmappable parameter type)"""
    assert [s.action_id for s in MANUAL_ACTION_SCHEMAS] == sorted(ACTION_PARAMETER_SCHEMA.keys())
    for schema in MANUAL_ACTION_SCHEMAS:
        assert schema.parameter_schema.keys() == ACTION_PARAMETER_SCHEMA[schema.action_id].keys()
