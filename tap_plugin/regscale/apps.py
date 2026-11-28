"""TAP RegScale plugin AppConfig."""

from tap_plugins.base import TapPluginConfig


class RegscaleConfig(TapPluginConfig):
    def ready(self) -> None:
        super().ready()  # MUST run first: it loads tap-plugin.toml
        # The Trust Center VDR emitter (req-regscale-emitter) registers here once core's emitter
        # primitive ships in a tap release (unified-systems-com/regscale-tap#1, second PR).
