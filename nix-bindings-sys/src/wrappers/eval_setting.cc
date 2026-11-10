// The evaluator settings get a copy during evaluator construction in Nix. Pointers in the lookup table for names of that copy still target the original object that was deleted. Name lookups in this shim compare names with the copy's own members. Only `restrict-eval` and `allowed-uris` pass through, the settings for Nix to read on each use.

#include <nix_api_expr_internal.h>
#include <nix_api_util.h>
#include <nix_api_util_internal.h>

#include "nix_api_expr_shim.h"

template <typename T>
static bool assign_if_named(nix::BaseSetting<T> &setting, const char *key,
                            const char *value) {
  if (setting.name != key)
    return false;
  setting.set(value);
  setting.overridden = true;
  return true;
}

nix_err nix_eval_state_set_setting(nix_c_context *context, EvalState *state,
                                   const char *key, const char *value) {
  if (context)
    context->last_err_code = NIX_OK;
  if (state == nullptr || key == nullptr || value == nullptr)
    return nix_set_err_msg(context, NIX_ERR_UNKNOWN, "null argument");
  if (!state->ownedSettings)
    return nix_set_err_msg(context, NIX_ERR_UNKNOWN,
                           "No settings belong to the evaluation state itself.");
  try {
    auto &settings = *state->ownedSettings;
    if (assign_if_named(settings.restrictEval, key, value) ||
        assign_if_named(settings.allowedUris, key, value))
      return NIX_OK;
    return nix_set_err_msg(
        context, NIX_ERR_KEY,
        "A built evaluator can accept changes to only two settings - restrict-eval and allowed-uris.");
  }
  NIXC_CATCH_ERRS
}
