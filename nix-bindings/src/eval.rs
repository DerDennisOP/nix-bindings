//! [`EvalState`] and [`EvalStateBuilder`]: the Nix evaluator handle and
//! its configuration.

#![cfg(feature = "expr")]

use std::{
  ffi::{CStr, CString, c_char, c_void},
  panic::{self, AssertUnwindSafe},
  path::Path,
  ptr::NonNull,
  sync::Arc,
};

use crate::{
  Context,
  Error,
  Result,
  Store,
  Value,
  error::{check_err, string_from_callback},
  sys,
};
#[cfg(feature = "shim")]
use crate::{StorePath, context::is_pure_eval};

/// Realises the derived paths (`/nix/store/<hash>-<name>.drv^out`) of an
/// import from derivation, returning once their outputs are valid in the
/// store.
pub type RealiseHook =
  Box<dyn Fn(&[String]) -> std::result::Result<(), String> + Send + Sync>;

/// Fetches an input missing from the store. Takes the request JSON
/// `{"builtin", "args", "storePath"?}` and returns the response JSON
/// `{"storePath", "attrs"?}` once that store path is valid.
pub type FetchHook =
  Box<dyn Fn(&str) -> std::result::Result<String, String> + Send + Sync>;

unsafe extern "C" fn realise_trampoline(
  user_data: *mut c_void,
  context: *mut sys::nix_c_context,
  derived_paths: *mut *const c_char,
  count: usize,
) -> sys::nix_err {
  let hook = unsafe { &*(user_data as *const RealiseHook) };
  let result = panic::catch_unwind(AssertUnwindSafe(|| {
    let paths: Vec<String> = if count == 0 {
      Vec::new()
    } else {
      unsafe { std::slice::from_raw_parts(derived_paths, count) }
        .iter()
        .map(|&path| {
          unsafe { CStr::from_ptr(path) }
            .to_string_lossy()
            .into_owned()
        })
        .collect()
    };
    hook(&paths)
  }));

  match hook_outcome(result, "realise hook") {
    Ok(()) => sys::nix_err_NIX_OK,
    Err(message) => unsafe { set_hook_error(context, message) },
  }
}

unsafe extern "C" fn fetch_trampoline(
  user_data: *mut c_void,
  context: *mut sys::nix_c_context,
  request_json: *const c_char,
  callback: sys::nix_get_string_callback,
  callback_user_data: *mut c_void,
) -> sys::nix_err {
  let hook = unsafe { &*(user_data as *const FetchHook) };
  let result = panic::catch_unwind(AssertUnwindSafe(|| {
    hook(&unsafe { CStr::from_ptr(request_json) }.to_string_lossy())
  }));

  let response = hook_outcome(result, "fetch hook").and_then(|response| {
    u32::try_from(response.len())
      .map(|len| (response, len))
      .map_err(|_| "fetch hook response is too long".to_owned())
  });
  match (response, callback) {
    (Ok((response, len)), Some(callback)) => {
      unsafe { callback(response.as_ptr().cast(), len, callback_user_data) };
      sys::nix_err_NIX_OK
    },
    (Ok(_), None) => sys::nix_err_NIX_OK,
    (Err(message), _) => unsafe { set_hook_error(context, message) },
  }
}

fn hook_outcome<T>(
  result: std::thread::Result<std::result::Result<T, String>>,
  hook: &str,
) -> std::result::Result<T, String> {
  result.unwrap_or_else(|payload| {
    let detail = payload
      .downcast_ref::<&'static str>()
      .map(|s| (*s).to_owned())
      .or_else(|| payload.downcast_ref::<String>().cloned())
      .unwrap_or_else(|| "unknown panic payload".to_owned());
    Err(format!("{hook} panicked: {detail}"))
  })
}

unsafe fn set_hook_error(
  context: *mut sys::nix_c_context,
  message: String,
) -> sys::nix_err {
  let message =
    CString::new(message).unwrap_or_else(|_| c"hook failed".to_owned());
  unsafe {
    sys::nix_set_err_msg(
      context,
      sys::nix_err_NIX_ERR_NIX_ERROR,
      message.as_ptr(),
    )
  }
}

#[derive(Default)]
struct Hooks {
  realise: Option<NonNull<RealiseHook>>,
  fetch:   Option<NonNull<FetchHook>>,
}

impl Drop for Hooks {
  fn drop(&mut self) {
    if let Some(hook) = self.realise.take() {
      drop(unsafe { Box::from_raw(hook.as_ptr()) });
    }
    if let Some(hook) = self.fetch.take() {
      drop(unsafe { Box::from_raw(hook.as_ptr()) });
    }
  }
}

/// Builder for Nix evaluation state.
///
/// This allows configuring the evaluation environment before creating
/// the evaluation state.
pub struct EvalStateBuilder {
  inner:     NonNull<sys::nix_eval_state_builder>,
  store:     Arc<Store>,
  context:   Arc<Context>,
  skip_load: bool,
  hooks:     Hooks,
}

impl EvalStateBuilder {
  /// Create a new evaluation state builder.
  ///
  /// # Arguments
  ///
  /// * `store` - The Nix store to use for evaluation
  ///
  /// # Errors
  ///
  /// Returns an error if the builder cannot be created.
  pub fn new(store: &Arc<Store>) -> Result<Self> {
    // SAFETY: store context and store are valid
    let builder_ptr = unsafe {
      sys::nix_eval_state_builder_new(store._context.as_ptr(), store.as_ptr())
    };

    let inner = NonNull::new(builder_ptr).ok_or(Error::NullPointer)?;

    Ok(EvalStateBuilder {
      inner,
      store: Arc::clone(store),
      context: Arc::clone(&store._context),
      skip_load: false,
      hooks: Hooks::default(),
    })
  }

  /// Set the lookup path (`NIX_PATH`) for `<...>` expressions.
  ///
  /// Each entry should be in the form `"name=path"` or just `"path"`,
  /// matching the format of `NIX_PATH` entries.
  ///
  /// # Errors
  ///
  /// Returns an error if the lookup path cannot be set.
  pub fn set_lookup_path(self, paths: &[impl AsRef<str>]) -> Result<Self> {
    let c_strings: Vec<CString> = paths
      .iter()
      .map(|s| CString::new(s.as_ref()))
      .collect::<std::result::Result<_, _>>()?;

    let mut ptrs: Vec<*const std::os::raw::c_char> =
      c_strings.iter().map(|cs| cs.as_ptr()).collect();
    ptrs.push(std::ptr::null());

    // SAFETY: context and builder are valid, ptrs is null-terminated
    unsafe {
      check_err(
        self.context.as_ptr(),
        sys::nix_eval_state_builder_set_lookup_path(
          self.context.as_ptr(),
          self.inner.as_ptr(),
          ptrs.as_mut_ptr(),
        ),
      )?;
    }

    Ok(self)
  }

  /// Apply flake settings to the evaluation state builder.
  ///
  /// This enables `builtins.getFlake` and related flake functionality
  /// in the resulting [`EvalState`].
  ///
  /// # Errors
  ///
  /// Returns an error if the flake settings cannot be applied.
  #[cfg(feature = "flake")]
  pub fn with_flake_settings(
    self,
    settings: &crate::flake::FlakeSettings,
  ) -> Result<Self> {
    // SAFETY: context, settings, and builder are valid
    unsafe {
      check_err(
        self.context.as_ptr(),
        sys::nix_flake_settings_add_to_eval_state_builder(
          self.context.as_ptr(),
          settings.as_ptr(),
          self.inner.as_ptr(),
        ),
      )?;
    }

    Ok(self)
  }

  /// Set an evaluation setting on the builder (e.g. `"eval-cache"`,
  /// `"pure-eval"`).
  ///
  /// Unlike [`Context::set_setting`](crate::Context::set_setting), which
  /// mutates global configuration, this applies to the builder's own
  /// evaluation settings, so the value reaches the [`EvalState`] produced by
  /// [`build`](Self::build).
  ///
  /// # Errors
  ///
  /// Returns [`Error::KeyNotFound`] if the setting key is unknown.
  pub fn set_setting(self, key: &str, value: &str) -> Result<Self> {
    let key_c = CString::new(key)?;
    let value_c = CString::new(value)?;
    // SAFETY: context, builder, and strings are valid
    unsafe {
      check_err(
        self.context.as_ptr(),
        sys::nix_eval_state_builder_set_setting(
          self.context.as_ptr(),
          self.inner.as_ptr(),
          key_c.as_ptr(),
          value_c.as_ptr(),
        ),
      )?;
    }

    Ok(self)
  }

  /// Realise the derivations of an import from derivation through `hook`
  /// instead of building them through the store.
  ///
  /// # Errors
  ///
  /// Returns an error if the hook cannot be installed.
  pub fn set_realise_hook(mut self, hook: RealiseHook) -> Result<Self> {
    let hook = NonNull::from(Box::leak(Box::new(hook)));
    let installed = unsafe {
      check_err(
        self.context.as_ptr(),
        sys::nix_eval_state_builder_set_realise_hook(
          self.context.as_ptr(),
          self.inner.as_ptr(),
          Some(realise_trampoline),
          hook.as_ptr().cast(),
        ),
      )
    };
    let unused = match installed {
      Ok(()) => self.hooks.realise.replace(hook),
      Err(_) => Some(hook),
    };
    drop(Hooks {
      realise: unused,
      fetch:   None,
    });
    installed.map(|()| self)
  }

  /// Fetch inputs that are not in the store through `hook` instead of the
  /// built-in fetchers. `path` inputs are still read directly.
  ///
  /// # Errors
  ///
  /// Returns an error if the hook cannot be installed.
  pub fn set_fetch_hook(mut self, hook: FetchHook) -> Result<Self> {
    let hook = NonNull::from(Box::leak(Box::new(hook)));
    let installed = unsafe {
      check_err(
        self.context.as_ptr(),
        sys::nix_eval_state_builder_set_fetch_hook(
          self.context.as_ptr(),
          self.inner.as_ptr(),
          Some(fetch_trampoline),
          hook.as_ptr().cast(),
        ),
      )
    };
    let unused = match installed {
      Ok(()) => self.hooks.fetch.replace(hook),
      Err(_) => Some(hook),
    };
    drop(Hooks {
      realise: None,
      fetch:   unused,
    });
    installed.map(|()| self)
  }

  /// Skip loading Nix configuration from the environment.
  ///
  /// By default [`build`](Self::build) calls `nix_eval_state_builder_load` to
  /// read configuration from environment variables and config files. Call
  /// this method to skip that step, which is useful in tests or sandboxed
  /// environments.
  #[must_use]
  pub fn no_load_config(mut self) -> Self {
    self.skip_load = true;
    self
  }

  /// Build the evaluation state.
  ///
  /// # Errors
  ///
  /// Returns an error if the evaluation state cannot be built.
  pub fn build(mut self) -> Result<EvalState> {
    if !self.skip_load {
      // SAFETY: context and builder are valid
      unsafe {
        check_err(
          self.context.as_ptr(),
          sys::nix_eval_state_builder_load(
            self.context.as_ptr(),
            self.inner.as_ptr(),
          ),
        )?;
      }
    }

    // SAFETY: context and builder are valid
    let state_ptr = unsafe {
      sys::nix_eval_state_build(self.context.as_ptr(), self.inner.as_ptr())
    };

    let inner = NonNull::new(state_ptr).ok_or(Error::NullPointer)?;

    Ok(EvalState {
      inner,
      store: self.store.clone(),
      context: self.context.clone(),
      hooks: std::mem::take(&mut self.hooks),
    })
  }
}

impl Drop for EvalStateBuilder {
  fn drop(&mut self) {
    // SAFETY: We own the builder and it's valid until drop
    unsafe {
      sys::nix_eval_state_builder_free(self.inner.as_ptr());
    }
  }
}

/// Nix evaluation state for evaluating expressions.
///
/// This provides the main interface for evaluating Nix expressions
/// and creating values.
pub struct EvalState {
  pub(crate) inner:   NonNull<sys::EvalState>,
  #[expect(dead_code, reason = "keeps the Arc<Store> alive Drop side-effects")]
  store:              Arc<Store>,
  pub(crate) context: Arc<Context>,
  #[expect(dead_code, reason = "frees the hooks after nix_state_free")]
  hooks:              Hooks,
}

impl EvalState {
  /// Evaluate a Nix expression from a string.
  ///
  /// # Arguments
  ///
  /// * `expr` - The Nix expression to evaluate
  /// * `path` - The path to use for error reporting (e.g., `"<eval>"`)
  ///
  /// # Errors
  ///
  /// Returns an error if evaluation fails.
  pub fn eval_from_string(&self, expr: &str, path: &str) -> Result<Value<'_>> {
    let expr_c = CString::new(expr)?;
    let path_c = CString::new(path)?;
    self.eval_from_cstr(&expr_c, &path_c)
  }

  /// Evaluate an expression without copying its NUL-terminated inputs.
  ///
  /// `path` is the base directory used to resolve relative paths.
  ///
  /// # Errors
  ///
  /// Returns an error if value allocation or evaluation fails.
  pub fn eval_from_cstr(&self, expr: &CStr, path: &CStr) -> Result<Value<'_>> {
    let value = self.alloc_value()?;

    // SAFETY: context, state, expression, path, and value are valid
    unsafe {
      check_err(
        self.context.as_ptr(),
        sys::nix_expr_eval_from_string(
          self.context.as_ptr(),
          self.inner.as_ptr(),
          expr.as_ptr(),
          path.as_ptr(),
          value.inner.as_ptr(),
        ),
      )?;
    }

    Ok(value)
  }

  /// Evaluate a Nix expression from a file.
  ///
  /// Reads the file at `path` as UTF-8, then evaluates its contents using the
  /// parent directory as the base path for relative imports. The base path is
  /// passed to Nix as a UTF-8 string; non-UTF-8 components are replaced
  /// lossily for the error-reporting label only.
  ///
  /// # Errors
  ///
  /// Returns an error if the file cannot be read as UTF-8 or if evaluation
  /// fails.
  pub fn eval_from_file(&self, path: impl AsRef<Path>) -> Result<Value<'_>> {
    let path = path.as_ref();
    let expr = std::fs::read_to_string(path).map_err(|e| {
      Error::Unknown(format!("Failed to read file {}: {e}", path.display()))
    })?;
    let base_path = path.parent().unwrap_or_else(|| Path::new("."));
    let base_str = base_path.to_string_lossy();
    self.eval_from_string(&expr, &base_str)
  }

  /// Allocate a new uninitialized value.
  ///
  /// # Errors
  ///
  /// Returns an error if value allocation fails.
  pub fn alloc_value(&self) -> Result<Value<'_>> {
    // SAFETY: context and state are valid
    let value_ptr = unsafe {
      sys::nix_alloc_value(self.context.as_ptr(), self.inner.as_ptr())
    };
    let inner = NonNull::new(value_ptr).ok_or(Error::NullPointer)?;

    Ok(Value { inner, state: self })
  }

  /// Create a Nix integer value.
  ///
  /// # Errors
  ///
  /// Returns an error if value allocation or initialization fails.
  pub fn make_int(&self, i: i64) -> Result<Value<'_>> {
    let v = self.alloc_value()?;
    // SAFETY: context and value are valid
    unsafe {
      check_err(
        self.context.as_ptr(),
        sys::nix_init_int(self.context.as_ptr(), v.inner.as_ptr(), i),
      )?;
    }
    Ok(v)
  }

  /// Create a Nix float value.
  ///
  /// # Errors
  ///
  /// Returns an error if value allocation or initialization fails.
  pub fn make_float(&self, f: f64) -> Result<Value<'_>> {
    let v = self.alloc_value()?;
    // SAFETY: context and value are valid
    unsafe {
      check_err(
        self.context.as_ptr(),
        sys::nix_init_float(self.context.as_ptr(), v.inner.as_ptr(), f),
      )?;
    }
    Ok(v)
  }

  /// Create a Nix boolean value.
  ///
  /// # Errors
  ///
  /// Returns an error if value allocation or initialization fails.
  pub fn make_bool(&self, b: bool) -> Result<Value<'_>> {
    let v = self.alloc_value()?;
    // SAFETY: context and value are valid
    unsafe {
      check_err(
        self.context.as_ptr(),
        sys::nix_init_bool(self.context.as_ptr(), v.inner.as_ptr(), b),
      )?;
    }
    Ok(v)
  }

  /// Create a Nix null value.
  ///
  /// # Errors
  ///
  /// Returns an error if value allocation or initialization fails.
  pub fn make_null(&self) -> Result<Value<'_>> {
    let v = self.alloc_value()?;
    // SAFETY: context and value are valid
    unsafe {
      check_err(
        self.context.as_ptr(),
        sys::nix_init_null(self.context.as_ptr(), v.inner.as_ptr()),
      )?;
    }
    Ok(v)
  }

  /// Create a Nix string value.
  ///
  /// # Errors
  ///
  /// Returns an error if value allocation, string conversion, or
  /// initialization fails.
  pub fn make_string(&self, s: &str) -> Result<Value<'_>> {
    let v = self.alloc_value()?;
    let s_c = CString::new(s)?;
    // SAFETY: context and value are valid
    unsafe {
      check_err(
        self.context.as_ptr(),
        sys::nix_init_string(
          self.context.as_ptr(),
          v.inner.as_ptr(),
          s_c.as_ptr(),
        ),
      )?;
    }
    Ok(v)
  }

  /// Create a Nix path value.
  ///
  /// # Pure Evaluation
  ///
  /// In pure-eval mode (`--pure-eval`) the Nix evaluator wraps the
  /// filesystem in an `AllowListSourceAccessor` that rejects any
  /// unregistered absolute path. When the `shim` feature is enabled this
  /// method automatically registers absolute paths via the shim's
  /// `nix_eval_state_allow_path` before constructing the value, mirroring
  /// what Nix's own fetch builtins do. Without `shim` you must arrange
  /// for allowPath yourself when [`crate::is_pure_eval`] returns true.
  ///
  /// # Errors
  ///
  /// Returns an error if value allocation, path conversion, or
  /// initialization fails.
  pub fn make_path(&self, path: impl AsRef<Path>) -> Result<Value<'_>> {
    let v = self.alloc_value()?;
    let path_str = path
      .as_ref()
      .to_str()
      .ok_or_else(|| Error::Unknown("Path is not valid UTF-8".to_string()))?;
    let path_c = CString::new(path_str)?;

    // See make_path note in old lib.rs for why we restrict auto-allow
    // to /nix/store/ paths.
    #[cfg(feature = "shim")]
    if path.as_ref().is_absolute()
      && path_str.starts_with("/nix/store/")
      && is_pure_eval()
    {
      self.allow_store_path(path_str)?;
    }

    // SAFETY: context, state, and value are valid
    unsafe {
      check_err(
        self.context.as_ptr(),
        sys::nix_init_path_string(
          self.context.as_ptr(),
          self.inner.as_ptr(),
          v.inner.as_ptr(),
          path_c.as_ptr(),
        ),
      )?;
    }
    Ok(v)
  }

  /// Allow a canonical Nix store path in this evaluation state.
  ///
  /// This restores access to a previously resolved store path in a fresh
  /// evaluator running with `restrict-eval`. It does not permit arbitrary
  /// filesystem paths: Nix parses and validates the supplied store path.
  ///
  /// # Errors
  ///
  /// Returns an error if `path` is not a valid store path or Nix cannot add it
  /// to this evaluation state's allowlist.
  #[cfg(feature = "shim")]
  pub fn allow_store_path(&self, path: &str) -> Result<()> {
    let path_c = CString::new(path)?;
    // SAFETY: context, state, and path are valid.
    unsafe {
      check_err(
        self.context.as_ptr(),
        sys::nix_eval_state_allow_path(
          self.context.as_ptr(),
          self.inner.as_ptr(),
          path_c.as_ptr(),
        ),
      )
    }
  }

  /// Change `"restrict-eval"` or `"allowed-uris"` on this built evaluator. Nix
  /// can read both on every URI check, so the change can take effect on the
  /// next evaluation.
  ///
  /// Use [`EvalStateBuilder::set_setting`] for all other setting keys.
  ///
  /// # Errors
  ///
  /// Other setting keys return [`Error::KeyNotFound`].
  #[cfg(feature = "shim")]
  pub fn set_evaluator_setting(&self, key: &str, value: &str) -> Result<()> {
    let key_c = CString::new(key)?;
    let value_c = CString::new(value)?;
    // SAFETY: context, state and strings are valid.
    unsafe {
      check_err(
        self.context.as_ptr(),
        sys::nix_eval_state_set_setting(
          self.context.as_ptr(),
          self.inner.as_ptr(),
          key_c.as_ptr(),
          value_c.as_ptr(),
        ),
      )
    }
  }

  /// Create a Nix list value from a slice of values.
  ///
  /// # Errors
  ///
  /// Returns an error if value allocation or list construction fails.
  pub fn make_list(&self, items: &[&Value<'_>]) -> Result<Value<'_>> {
    // SAFETY: context and state are valid
    let builder = unsafe {
      sys::nix_make_list_builder(
        self.context.as_ptr(),
        self.inner.as_ptr(),
        items.len(),
      )
    };
    if builder.is_null() {
      return Err(Error::NullPointer);
    }

    struct ListBuilderGuard(*mut sys::ListBuilder);
    impl Drop for ListBuilderGuard {
      fn drop(&mut self) {
        unsafe { sys::nix_list_builder_free(self.0) };
      }
    }
    let _guard = ListBuilderGuard(builder);

    for (i, item) in items.iter().enumerate() {
      // SAFETY: context, builder, and value are valid; index in bounds
      unsafe {
        check_err(
          self.context.as_ptr(),
          sys::nix_list_builder_insert(
            self.context.as_ptr(),
            builder,
            i as std::os::raw::c_uint,
            item.inner.as_ptr(),
          ),
        )?;
      }
    }

    let result = self.alloc_value()?;
    // SAFETY: context, builder, and result value are valid
    unsafe {
      check_err(
        self.context.as_ptr(),
        sys::nix_make_list(
          self.context.as_ptr(),
          builder,
          result.inner.as_ptr(),
        ),
      )?;
    }

    Ok(result)
  }

  /// Create a Nix attribute set from key-value pairs.
  ///
  /// # Errors
  ///
  /// Returns an error if value allocation or attribute set construction
  /// fails.
  pub fn make_attrs<'s>(
    &'s self,
    pairs: &[(&str, &Value<'_>)],
  ) -> Result<Value<'s>> {
    // SAFETY: context and state are valid
    let builder = unsafe {
      sys::nix_make_bindings_builder(
        self.context.as_ptr(),
        self.inner.as_ptr(),
        pairs.len(),
      )
    };
    if builder.is_null() {
      return Err(Error::NullPointer);
    }

    struct BindingsBuilderGuard(*mut sys::BindingsBuilder);
    impl Drop for BindingsBuilderGuard {
      fn drop(&mut self) {
        unsafe { sys::nix_bindings_builder_free(self.0) };
      }
    }
    let _guard = BindingsBuilderGuard(builder);

    for (key, value) in pairs {
      let key_c = CString::new(*key)?;
      // SAFETY: context, builder, key, and value are valid
      unsafe {
        check_err(
          self.context.as_ptr(),
          sys::nix_bindings_builder_insert(
            self.context.as_ptr(),
            builder,
            key_c.as_ptr(),
            value.inner.as_ptr(),
          ),
        )?;
      }
    }

    let result = self.alloc_value()?;
    // SAFETY: context, builder, and result value are valid
    unsafe {
      check_err(
        self.context.as_ptr(),
        sys::nix_make_attrs(
          self.context.as_ptr(),
          result.inner.as_ptr(),
          builder,
        ),
      )?;
    }

    Ok(result)
  }

  /// Determine whether a value is a derivation and return its store path.
  ///
  /// Forces `value` and, if it is a derivation, returns a newly allocated
  /// [`StorePath`] for its `.drvPath`. Returns `Ok(None)` when the value is
  /// not a derivation. An exception raised during forcing propagates as
  /// `Err(...)`.
  ///
  /// # Errors
  ///
  /// Returns an error if forcing the value raises a Nix exception.
  #[cfg(feature = "shim")]
  pub fn get_derivation(&self, value: &Value<'_>) -> Result<Option<StorePath>> {
    // SAFETY: context, state, and value are valid for the call duration.
    let path_ptr = unsafe {
      sys::nix_get_derivation(
        self.context.as_ptr(),
        self.inner.as_ptr(),
        value.inner.as_ptr(),
        false,
      )
    };

    if path_ptr.is_null() {
      // NIXC_CATCH_ERRS_NULL sets last_err_code on exception. A plain null
      // (no exception, maybePkg was empty) leaves last_err_code at NIX_OK.
      // SAFETY: context is valid for the lifetime of self.
      unsafe {
        let ctx = self.context.as_ptr();
        let code = sys::nix_err_code(ctx);
        check_err(ctx, code)?;
      }
      return Ok(None);
    }

    let inner = NonNull::new(path_ptr).ok_or(Error::NullPointer)?;
    Ok(Some(StorePath {
      inner,
      _context: Arc::clone(&self.context),
    }))
  }

  /// Call a function using an attribute set as its argument source.
  ///
  /// Forces `fn_val` and writes the result into a newly allocated value:
  ///
  /// - If `fn_val` is a function with named formals, each formal is looked up
  ///   in `auto_args`; formals with defaults that are absent from `auto_args`
  ///   use their defaults.
  /// - If `auto_args` is `None`, empty bindings are supplied (every formal must
  ///   then have a default).
  /// - If `fn_val` is not a function, the value is copied to the result
  ///   unchanged.
  ///
  /// # Errors
  ///
  /// Returns an error if the call fails.
  #[cfg(feature = "shim")]
  pub fn auto_call_function<'s>(
    &'s self,
    auto_args: Option<&Value<'_>>,
    fn_val: &Value<'_>,
  ) -> Result<Value<'s>> {
    let result = self.alloc_value()?;
    let auto_args_ptr =
      auto_args.map_or(std::ptr::null_mut(), |v| v.inner.as_ptr());

    // SAFETY: context, state, auto_args_ptr (null or valid), fn_val, and
    // result are all valid for the call duration.
    unsafe {
      check_err(
        self.context.as_ptr(),
        sys::nix_value_auto_call_function(
          self.context.as_ptr(),
          self.inner.as_ptr(),
          auto_args_ptr,
          fn_val.inner.as_ptr(),
          result.inner.as_ptr(),
        ),
      )?;
    }

    Ok(result)
  }

  /// Read the evaluator statistics for this state as a JSON string
  /// (cpuTime, nrThunks, nrAvoided, memory/GC counters, ...).
  ///
  /// # Errors
  ///
  /// Returns an error if the C API call fails.
  pub fn statistics_json(&self) -> Result<String> {
    let mut err = sys::nix_err_NIX_OK;
    // SAFETY: context and state are valid for the call; the closure runs
    // synchronously and collects the JSON string.
    let result = unsafe {
      string_from_callback(|cb, ud| {
        err = sys::nix_eval_state_get_stats_json(
          self.context.as_ptr(),
          self.as_ptr(),
          cb,
          ud,
        );
      })
    };
    check_err(unsafe { self.context.as_ptr() }, err)?;

    result.ok_or(Error::NullPointer)
  }

  /// Read the lean evaluator counters (thunks, calls, lookups, GC heap/total)
  /// without JSON serialization. Poll per request and diff two snapshots via
  /// [`EvalStats::saturating_sub`] for per-evaluation cost.
  ///
  /// # Errors
  ///
  /// Returns an error if the C API call fails.
  pub fn stats(&self) -> Result<EvalStats> {
    self.stats_with(&self.context)
  }

  /// Read the same counters through `context` instead of the state's own
  /// context, so a second thread can poll them with a context of its own.
  ///
  /// # Errors
  ///
  /// Returns an error if the C API call fails.
  pub fn stats_with(&self, context: &Context) -> Result<EvalStats> {
    // SAFETY: a zeroed POD is a valid initial nix_eval_stats. The counters are
    // atomics and the GC numbers come from GC_get_heap_usage_safe, so reading
    // them beside a running evaluation is sound.
    let mut raw: sys::nix_eval_stats = unsafe { std::mem::zeroed() };
    let err = unsafe {
      sys::nix_eval_state_get_stats(context.as_ptr(), self.as_ptr(), &mut raw)
    };
    check_err(unsafe { context.as_ptr() }, err)?;

    Ok(EvalStats {
      nr_thunks:         raw.nr_thunks,
      nr_function_calls: raw.nr_function_calls,
      nr_primop_calls:   raw.nr_primop_calls,
      nr_lookups:        raw.nr_lookups,
      nr_op_updates:     raw.nr_op_updates,
      gc_heap_size:      raw.gc_heap_size,
      gc_total_bytes:    raw.gc_total_bytes,
    })
  }

  /// Get the raw state pointer.
  ///
  /// # Safety
  ///
  /// The caller must ensure the pointer is used safely.
  pub(crate) unsafe fn as_ptr(&self) -> *mut sys::EvalState {
    self.inner.as_ptr()
  }
}

/// Lean snapshot of the evaluator's cumulative counters, read via
/// [`EvalState::stats`]. Counters are monotonic over an `EvalState`'s lifetime;
/// `gc_heap_size` is a gauge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EvalStats {
  /// Thunks allocated during evaluation.
  pub nr_thunks:         u64,
  /// Lambda/function calls performed.
  pub nr_function_calls: u64,
  /// Primop invocations performed.
  pub nr_primop_calls:   u64,
  /// Variable and attribute lookups performed.
  pub nr_lookups:        u64,
  /// `//` update-operator evaluations.
  pub nr_op_updates:     u64,
  /// Current GC heap size in bytes (gauge, not cumulative).
  pub gc_heap_size:      u64,
  /// Cumulative bytes allocated by the GC.
  pub gc_total_bytes:    u64,
}

impl EvalStats {
  /// Field-wise saturating difference (`self - base`) for per-eval deltas.
  /// `gc_heap_size` is a gauge, so the current value is kept (not diffed).
  pub fn saturating_sub(&self, base: &EvalStats) -> EvalStats {
    EvalStats {
      nr_thunks:         self.nr_thunks.saturating_sub(base.nr_thunks),
      nr_function_calls: self.nr_function_calls.saturating_sub(base.nr_function_calls),
      nr_primop_calls:   self.nr_primop_calls.saturating_sub(base.nr_primop_calls),
      nr_lookups:        self.nr_lookups.saturating_sub(base.nr_lookups),
      nr_op_updates:     self.nr_op_updates.saturating_sub(base.nr_op_updates),
      gc_heap_size:      self.gc_heap_size,
      gc_total_bytes:    self.gc_total_bytes.saturating_sub(base.gc_total_bytes),
    }
  }
}

impl Drop for EvalState {
  fn drop(&mut self) {
    // SAFETY: We own the state and it's valid until drop
    unsafe {
      sys::nix_state_free(self.inner.as_ptr());
    }
  }
}

#[cfg(test)]
mod tests {
  use std::sync::Mutex;

  use serial_test::serial;

  use super::*;

  const UNREACHABLE_TREE: &str = r#"(builtins.fetchTree { type = "tarball"; url = "http://127.0.0.1:1/x"; }).outPath"#;

  fn state_with_fetch_hook(hook: FetchHook) -> EvalState {
    let ctx = Arc::new(Context::new().unwrap());
    let store = Arc::new(Store::open(&ctx, None).unwrap());
    EvalStateBuilder::new(&store)
      .unwrap()
      .set_setting("pure-eval", "false")
      .unwrap()
      .set_fetch_hook(hook)
      .unwrap()
      .build()
      .unwrap()
  }

  #[test]
  #[serial]
  fn a_fetch_hook_answers_a_missing_tree() {
    let answer: Arc<Mutex<Option<(String, String)>>> = Arc::default();
    let requests: Arc<Mutex<Vec<String>>> = Arc::default();
    let state = state_with_fetch_hook({
      let answer = Arc::clone(&answer);
      let requests = Arc::clone(&requests);
      Box::new(move |request| {
        requests.lock().unwrap().push(request.to_owned());
        let (path, nar_hash) = answer.lock().unwrap().clone().unwrap();
        Ok(format!(
          r#"{{"storePath":"{path}","attrs":{{"type":"tarball","url":"http://127.0.0.1:1/x","narHash":"{nar_hash}"}}}}"#
        ))
      })
    });
    let local = state
      .eval_from_string(
        r#"let tree = builtins.fetchTree { type = "path"; path = builtins.unsafeDiscardStringContext (builtins.toFile "x" "hello"); }; in [ tree.outPath tree.narHash ]"#,
        "<eval>",
      )
      .unwrap();
    let path = local.list_get(0).unwrap().as_string().unwrap();
    let nar_hash = local.list_get(1).unwrap().as_string().unwrap();
    *answer.lock().unwrap() = Some((path.clone(), nar_hash));

    let out_path = state
      .eval_from_string(UNREACHABLE_TREE, "<eval>")
      .unwrap()
      .as_string()
      .unwrap();

    assert_eq!(out_path, path);
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].contains(r#""builtin":"fetchTree""#));
    assert!(requests[0].contains(r#""url":"http://127.0.0.1:1/x""#));
  }

  #[test]
  #[serial]
  fn a_failing_fetch_hook_sets_its_message() {
    let state =
      state_with_fetch_hook(Box::new(|_| Err("no route to x".to_owned())));

    let err = state
      .eval_from_string(UNREACHABLE_TREE, "<eval>")
      .unwrap_err();

    assert!(err.to_string().contains("no route to x"), "{err}");
  }

  #[test]
  #[serial]
  #[cfg(feature = "shim")]
  fn a_built_evaluator_switches_its_uri_restriction() {
    let state =
      state_with_fetch_hook(Box::new(|_| Err("no route to x".to_owned())));
    let fetch_error = || {
      state
        .eval_from_string(UNREACHABLE_TREE, "<eval>")
        .unwrap_err()
        .to_string()
    };

    state
      .set_evaluator_setting("restrict-eval", "true")
      .unwrap();
    assert!(fetch_error().contains("forbidden in restricted mode"));

    state
      .set_evaluator_setting("allowed-uris", "http://127.0.0.1:1")
      .unwrap();
    assert!(fetch_error().contains("no route to x"));

    state.set_evaluator_setting("allowed-uris", "").unwrap();
    state
      .set_evaluator_setting("restrict-eval", "false")
      .unwrap();
    assert!(fetch_error().contains("no route to x"));
  }

  #[test]
  #[serial]
  #[cfg(feature = "shim")]
  fn an_unknown_evaluator_setting_is_refused() {
    let state =
      state_with_fetch_hook(Box::new(|_| Err("no route to x".to_owned())));

    let err = state
      .set_evaluator_setting("no-such-setting", "1")
      .unwrap_err();

    assert!(matches!(err, Error::KeyNotFound(_)), "{err}");
  }

  #[test]
  fn a_failing_realise_hook_sets_its_message_on_the_context() {
    let context = Context::new().unwrap();
    let hook: RealiseHook = Box::new(|_| Err("nope".to_owned()));
    let path = c"/nix/store/00000000000000000000000000000000-x.drv^out";
    let mut paths = [path.as_ptr()];

    let err = unsafe {
      realise_trampoline(
        (&raw const hook).cast_mut().cast(),
        context.as_ptr(),
        paths.as_mut_ptr(),
        paths.len(),
      )
    };

    assert_eq!(err, sys::nix_err_NIX_ERR_NIX_ERROR);
    let message = unsafe {
      CStr::from_ptr(sys::nix_err_msg(
        std::ptr::null_mut(),
        context.as_ptr(),
        std::ptr::null_mut(),
      ))
    };
    assert_eq!(message.to_str().unwrap(), "nope");
  }
}
