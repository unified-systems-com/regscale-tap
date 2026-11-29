"""TAP RegScale plugin AppConfig."""

from tap_plugins.base import TapPluginConfig


class RegscaleConfig(TapPluginConfig):
    def ready(self) -> None:
        super().ready()  # MUST run first: it loads tap-plugin.toml

        # Inside ready(), not at module top, to keep app loading light.
        from tap_plugin.regscale.emitters.trust_center_vdr import TrustCenterVdrEmitter

        from tap_cares.registry import register_emitter

        register_emitter(
            "trust_center_vdr",
            TrustCenterVdrEmitter,
            scope="regscale",
            name="Trust Center VDR",
            description=(
                "Sends every finding evaluated under the configured VDR scheme to one RegScale Trust Center "
                "system, one ingest record per finding, then has Trust Center publish its Vulnerability "
                "Detail Report when the ingest left nothing out. Operator-configured and armed; sends nothing "
                "until armed."
            ),
        )
