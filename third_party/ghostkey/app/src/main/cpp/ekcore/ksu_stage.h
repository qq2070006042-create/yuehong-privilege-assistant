/*
 * ksu_stage.h - Yuehong fail-closed replacement (assistant adaptation).
 *
 * The upstream embedded stage script (MIT, ExtractKit payload/src/ksu_stage.sh)
 * borrows ksud across manager packages and overwrites /data/adb/ksud. Both
 * violate the assistant's selected-manager-only policy, so the embedded
 * fallback is replaced by this refusal stub. The production handoff uses the
 * host-staged self-only script passed via EXTRACTKIT_STAGE (the GPL-2.0
 * ExtractKit-99491 stage asset, distributed separately with its license).
 * write_ksu_script() additionally skips writing anything when an external
 * stage is configured.
 */
#ifndef KSU_STAGE_H
#define KSU_STAGE_H

static const char KSU_STAGE_SCRIPT[] =
	"#!/system/bin/sh\n"
	"echo '[ksu] embedded stage disabled (Yuehong): EXTRACTKIT_STAGE must point to the host-staged self-only script' >&2\n"
	"exit 5\n";

#endif /* KSU_STAGE_H */
