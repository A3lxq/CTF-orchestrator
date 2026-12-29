from . import domainzero_god_pipeline, legendary_ferrymans_relay

# box_id -> bring_up(container, team_secret, images, flag_prefix) callable. A plain
# lookup dict, not dynamic-import machinery -- two entries is still
# small enough that a reusable nested-compose-replay DSL would be
# premature generality (see legendary_ferrymans_relay's own module
# docstring for why its bring-up is a bespoke, explicit command list).
BRING_UPS = {
    "legendary-ferrymans-relay": legendary_ferrymans_relay.bring_up,
    "domainzero-god-pipeline": domainzero_god_pipeline.bring_up,
}
