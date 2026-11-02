use crate::declaration::page::generic_argument;
use crate::syntax::{key, reject_generics, stable_id, text_type, validate_field_type};
use proc_macro2::TokenStream as Tokens;
use quote::quote;
use std::collections::BTreeSet;
use syn::{
    Data, DeriveInput, Expr, Fields, Ident, LitInt, LitStr, Token, parenthesized, spanned::Spanned,
};

pub(crate) fn expand_resource(input: DeriveInput) -> syn::Result<Tokens> {
    reject_generics(&input)?;
    let (persistent_key, expiry, unique, search) = authority_options(&input)?;
    let Data::Struct(data) = &input.data else {
        return Err(syn::Error::new(
            input.span(),
            "Resource requires a named struct",
        ));
    };
    let Fields::Named(fields) = &data.fields else {
        return Err(syn::Error::new(
            data.fields.span(),
            "Resource requires named fields",
        ));
    };
    let mut out = ResourceFields::new();
    let mut identity = false;
    let mut id_name = None;
    let name = &input.ident;
    for field in &fields.named {
        let rust_name = field.ident.as_ref().expect("named field");
        let ids: Vec<_> = field
            .attrs
            .iter()
            .filter(|attr| attr.path().is_ident("id"))
            .collect();
        if !ids.is_empty() {
            if identity || ids.len() != 1 || !matches!(ids[0].meta, syn::Meta::Path(_)) {
                return Err(syn::Error::new(
                    field.span(),
                    "Resource requires exactly one #[id] field",
                ));
            }
            if field.attrs.iter().any(|attr| attr.path().is_ident("field")) {
                return Err(syn::Error::new(
                    field.span(),
                    "the host-generated id cannot be a stored application field",
                ));
            }
            identity = true;
            id_name = Some(rust_name);
            out.decoding
                .push(quote!(#rust_name: ::noxide::Id::<Self>::new(record.id)));
            continue;
        }
        stored_field(field, name, rust_name, &mut out)?;
    }
    if !identity {
        return Err(syn::Error::new(
            name.span(),
            "Resource requires one #[id] field",
        ));
    }
    if out.definitions.is_empty() || out.definitions.len() > 8 {
        return Err(syn::Error::new(
            name.span(),
            "Resource requires between 1 and 8 stored fields",
        ));
    }
    let id_name = id_name.expect("checked id");
    let GateState {
        tokens: gate,
        field: gate_field,
        ..
    } = out.gate;
    let (definitions, decoding, specs, handles) =
        (out.definitions, out.decoding, out.specs, out.handles);
    let expiry = expiry_tokens(expiry);
    let unique = unique_tokens(name, &unique);
    let search = search_tokens(name, search);
    Ok(quote! {
        impl ::noxide::ResourceType for #name {
            const GATE_FIELD: u32 = #gate_field;
            fn record_id(&self) -> u64 { self.#id_name.get() }
            const KEY: &'static str = #persistent_key;
            fn definition() -> ::noxide::__private::Resource {
                ::noxide::__private::Resource {
                    search: #search,
                    expiry: #expiry, unique: vec![#(#unique),*],
                    id: ::noxide::stable_id(<Self as ::noxide::ResourceType>::KEY), name: <Self as ::noxide::ResourceType>::KEY.into(), fields: vec![#(#definitions),*], gate: #gate,
                }
            }
            fn from_record(record: ::noxide::__private::Record) -> Self {
                assert_eq!(record.resource, ::noxide::stable_id(<Self as ::noxide::ResourceType>::KEY), "host resource type");
                Self { #(#decoding),* }
            }
        }
        impl #name { #(#handles)* }
        #(#specs)*
    })
}

/// What a resource's stored fields contribute to its expansion.
struct ResourceFields {
    definitions: Vec<Tokens>,
    decoding: Vec<Tokens>,
    specs: Vec<Tokens>,
    handles: Vec<Tokens>,
    keys: BTreeSet<String>,
    hashes: BTreeSet<u32>,
    accounts: u32,
    references: u32,
    gate: GateState,
}

impl ResourceFields {
    fn new() -> Self {
        Self {
            definitions: Vec::new(),
            decoding: Vec::new(),
            specs: Vec::new(),
            handles: Vec::new(),
            keys: BTreeSet::new(),
            hashes: BTreeSet::new(),
            accounts: 0,
            references: 0,
            gate: GateState {
                tokens: quote!(None),
                field: 0,
                present: false,
            },
        }
    }
}

/// One stored field: check its options, then record its definition and accessors.
fn stored_field(
    field: &syn::Field,
    name: &Ident,
    rust_name: &Ident,
    out: &mut ResourceFields,
) -> syn::Result<()> {
    let ty = &field.ty;
    let parent = generic_argument(ty)
        .ok()
        .filter(|(kind, _)| *kind == "Id")
        .map(|(_, ty)| ty);
    let account = count_field_kinds(ty, parent.is_some(), out)?;
    let scalar_ty = generic_argument(ty)
        .ok()
        .filter(|(kind, _)| *kind == "Option")
        .map(|(_, inner)| inner)
        .unwrap_or(ty);
    let duration = matches!(scalar_ty,syn::Type::Path(path) if path.path.segments.last().is_some_and(|segment|segment.ident=="Duration"));
    let FieldOptions {
        max_duration_seconds,
        scope,
        immutable,
        initial,
        visible,
        create_when,
        field_key,
        label,
        maximum,
        min,
        max,
    } = field_options(field, ty, parent.is_some(), duration, account)?;
    if account && !scope {
        return Err(syn::Error::new(
            ty.span(),
            "AccountId requires scope = same_tenant",
        ));
    }
    let field_key =
        key(field_key.unwrap_or_else(|| LitStr::new(&rust_name.to_string(), rust_name.span())))?;
    if !out.keys.insert(field_key.value()) {
        return Err(syn::Error::new(
            field_key.span(),
            "duplicate persistent field key",
        ));
    }
    let (maximum, default_maximum, maximum_value) = field_maximum(field, ty, maximum)?;
    let label = field_label(rust_name, label)?;
    let bounds = field_bounds(
        ty,
        rust_name,
        &field_key,
        (parent, duration, account),
        BoundOptions {
            max_duration_seconds,
            has_initial: initial.is_some(),
            min,
            max,
            visible,
            create_when,
        },
        &mut out.gate,
    )?;
    let initial = initial_tokens(initial, maximum_value)?;
    let maximum_output = if default_maximum {
        quote!(match &kind {
            ::noxide::FieldKind::Blob { .. } | ::noxide::FieldKind::UploadHandle { .. } => 67,
            _ => 64,
        })
    } else {
        quote!(#maximum)
    };
    out.definitions.push(quote! {{
        let kind={#bounds};
        ::noxide::__private::TextField {
            immutable: #immutable,
            name: #field_key.into(), label: #label.into(), max_bytes: #maximum_output,
            initial: #initial, kind, optional: <#ty as ::noxide::FieldValue>::OPTIONAL,
        }
    }});
    out.decoding.push(quote! {
        #rust_name: <#ty as ::noxide::FieldValue>::decode(record.fields.get(#field_key).expect("host resource field"))
    });
    let hash = stable_id(&rust_name.to_string());
    if !out.hashes.insert(hash) {
        return Err(syn::Error::new(
            rust_name.span(),
            "field identifier collision",
        ));
    }
    out.specs.push(quote! {
        impl ::noxide::FieldSpec<#hash> for #name {
            type Value = #ty;
            const IMMUTABLE: bool = #immutable || <#ty as ::noxide::FieldValue>::IMMUTABLE;
            const KEY: &'static str = #field_key;
        }
    });
    out.handles.push(quote! {
        #[allow(non_upper_case_globals)]
        pub const #rust_name: ::noxide::Field<Self, #ty> = ::noxide::Field::new(#field_key);
    });
    Ok(())
}

fn initial_tokens(initial: Option<syn::LitBool>, maximum_value: u32) -> syn::Result<Tokens> {
    Ok(match initial {
        Some(value) => {
            let encoded = value.value.to_string();
            if encoded.len() > maximum_value as usize {
                return Err(syn::Error::new(value.span(), "initial exceeds max_bytes"));
            }
            quote!(Some(#encoded.into()))
        }
        None => quote!(None),
    })
}

/// Count limited field kinds. Returns whether this field holds an account.
fn count_field_kinds(
    ty: &syn::Type,
    has_parent: bool,
    out: &mut ResourceFields,
) -> syn::Result<bool> {
    if has_parent {
        out.references += 1;
        if out.references > 4 {
            return Err(syn::Error::new(
                ty.span(),
                "at most four reference fields per resource",
            ));
        }
    }
    if !has_parent {
        validate_field_type(ty, false)?;
    }
    let account = matches!(ty, syn::Type::Path(p) if p.path.segments.last().is_some_and(|s| s.ident == "AccountId"));
    if account {
        out.accounts += 1;
        if out.accounts > 4 {
            return Err(syn::Error::new(
                ty.span(),
                "at most four account fields per resource",
            ));
        }
    }
    Ok(account)
}

/// A field's options as declared, before they are checked against its type.
struct FieldOptions {
    max_duration_seconds: Option<i64>,
    scope: bool,
    immutable: bool,
    initial: Option<syn::LitBool>,
    visible: Option<(Ident, Expr)>,
    create_when: Option<(Ident, Expr)>,
    field_key: Option<LitStr>,
    label: Option<LitStr>,
    maximum: Option<LitInt>,
    min: Option<Expr>,
    max: Option<Expr>,
}

// A flat parse of a field's declared options.
#[allow(clippy::too_many_lines)]
fn field_options(
    field: &syn::Field,
    ty: &syn::Type,
    has_parent: bool,
    duration: bool,
    account: bool,
) -> syn::Result<FieldOptions> {
    let mut max_duration_seconds = None;
    let mut scope = false;
    let mut immutable = false;
    let mut initial = None;
    let mut visible = None;
    let mut create_when = None;
    let mut field_key = None;
    let mut label = None;
    let mut maximum = None;
    let mut min = None;
    let mut max = None;
    let attrs: Vec<_> = field
        .attrs
        .iter()
        .filter(|attr| attr.path().is_ident("field"))
        .collect();
    if attrs.len() > 1 || (attrs.is_empty() && !has_parent) {
        return Err(syn::Error::new(
            field.span(),
            "stored fields require #[field(...)]",
        ));
    }
    if let Some(attr) = attrs.first() {
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("immutable") {
                if immutable {
                    return Err(meta.error("duplicate immutable field declaration"));
                }
                immutable = true;
                return Ok(());
            }

            if meta.path.is_ident("max_duration_seconds") {
                if !duration || max_duration_seconds.is_some() {
                    return Err(meta.error("max_duration_seconds requires a Duration field"));
                }
                let seconds = meta.value()?.parse::<LitInt>()?.base10_parse::<i64>()?;
                max_duration_seconds = Some(
                    seconds
                        .checked_mul(1000)
                        .ok_or_else(|| meta.error("duration bound overflow"))?,
                );
                return Ok(());
            }
            if meta.path.is_ident("scope") {
                let value: Ident = meta.value()?.parse()?;
                if scope || !account || value != "same_tenant" {
                    return Err(meta.error("account fields require scope = same_tenant"));
                }
                scope = true;
                return Ok(());
            }
            if meta.path.is_ident("initial") {
                if initial.is_some() {
                    return Err(meta.error("duplicate initial value"));
                }
                if quote!(#ty).to_string() != "bool" {
                    return Err(meta.error("initial requires a non-optional bool field"));
                }
                let value: syn::LitBool = meta.value()?.parse()?;
                initial = Some(value);
                return Ok(());
            }
            if meta.path.is_ident("visible") || meta.path.is_ident("create_when") {
                let content;
                parenthesized!(content in meta.input);
                let name: Ident = content.parse()?;
                content.parse::<Token![=]>()?;
                let value: Expr = content.parse()?;
                if !content.is_empty() {
                    return Err(content.error("expected one parent predicate"));
                }
                let slot = if meta.path.is_ident("visible") {
                    &mut visible
                } else {
                    &mut create_when
                };
                if slot.replace((name, value)).is_some() {
                    return Err(meta.error("duplicate parent predicate"));
                }
            } else if meta.path.is_ident("key") && field_key.is_none() {
                field_key = Some(key(meta.value()?.parse()?)?);
            } else if meta.path.is_ident("label") && label.is_none() {
                label = Some(meta.value()?.parse::<LitStr>()?);
            } else if meta.path.is_ident("max_bytes") && maximum.is_none() {
                maximum = Some(meta.value()?.parse::<LitInt>()?);
            } else if meta.path.is_ident("min") && min.is_none() {
                min = Some(meta.value()?.parse::<Expr>()?);
            } else if meta.path.is_ident("max") && max.is_none() {
                max = Some(meta.value()?.parse::<Expr>()?);
            } else {
                return Err(meta.error("unknown or duplicate field option"));
            }
            Ok(())
        })?;
    }
    Ok(FieldOptions {
        max_duration_seconds,
        scope,
        immutable,
        initial,
        visible,
        create_when,
        field_key,
        label,
        maximum,
        min,
        max,
    })
}

/// The field's byte limit, whether it is the default, and its value.
fn field_maximum(
    field: &syn::Field,
    ty: &syn::Type,
    maximum: Option<LitInt>,
) -> syn::Result<(LitInt, bool, u32)> {
    if text_type(ty) && maximum.is_none() {
        return Err(syn::Error::new(
            ty.span(),
            "text fields require an explicit max_bytes bound",
        ));
    }
    let default_maximum = maximum.is_none();
    let maximum = maximum.unwrap_or_else(|| LitInt::new("64", field.span()));
    let maximum_value = maximum.base10_parse::<u32>()?;
    if maximum_value == 0 || maximum_value > 4096 {
        return Err(syn::Error::new(
            maximum.span(),
            "max_bytes must be between 1 and 4096",
        ));
    }
    Ok((maximum, default_maximum, maximum_value))
}

fn field_label(rust_name: &Ident, label: Option<LitStr>) -> syn::Result<LitStr> {
    let label = label.unwrap_or_else(|| {
        let mut text = rust_name.to_string().replace('_', " ");
        if let Some(first) = text.get_mut(..1) {
            first.make_ascii_uppercase();
        }
        LitStr::new(&text, rust_name.span())
    });
    if label.value().is_empty()
        || label.value().len() > 128
        || label.value().chars().any(char::is_control)
    {
        return Err(syn::Error::new(
            label.span(),
            "labels must contain 1 to 128 bytes without control characters",
        ));
    }
    Ok(label)
}

/// The resource's single gated reference, once one is declared.
struct GateState {
    tokens: Tokens,
    field: u32,
    present: bool,
}

/// The options that decide a field's kind.
struct BoundOptions {
    max_duration_seconds: Option<i64>,
    has_initial: bool,
    min: Option<Expr>,
    max: Option<Expr>,
    visible: Option<(Ident, Expr)>,
    create_when: Option<(Ident, Expr)>,
}

/// The field's kind. A gate on a reference also records itself in `gate`.
fn field_bounds(
    ty: &syn::Type,
    rust_name: &Ident,
    field_key: &LitStr,
    (parent, duration, account): (Option<&syn::Type>, bool, bool),
    options: BoundOptions,
    gate: &mut GateState,
) -> syn::Result<Tokens> {
    let BoundOptions {
        max_duration_seconds,
        has_initial,
        min,
        max,
        visible,
        create_when,
    } = options;
    Ok(if duration {
        let millis = max_duration_seconds.ok_or_else(|| {
            syn::Error::new(ty.span(), "Duration fields require max_duration_seconds")
        })?;
        if min.is_some()
            || max.is_some()
            || has_initial
            || visible.is_some()
            || create_when.is_some()
        {
            return Err(syn::Error::new(
                ty.span(),
                "duration requires only its explicit maximum and presentation options",
            ));
        }
        quote!(::noxide::FieldKind::Duration { max_millis: #millis })
    } else if account {
        if min.is_some() || max.is_some() || visible.is_some() || create_when.is_some() {
            return Err(syn::Error::new(
                ty.span(),
                "account fields accept only scope and presentation options",
            ));
        }
        quote!(::noxide::FieldKind::Account {
            scope: ::noxide::__private::AccountScope::SameTenant
        })
    } else if let Some(parent) = parent {
        if min.is_some() || max.is_some() || has_initial {
            return Err(syn::Error::new(
                ty.span(),
                "references cannot have initial values or numeric bounds",
            ));
        }
        declare_gate(ty, rust_name, field_key, parent, visible, create_when, gate)?;
        quote!(::noxide::FieldKind::Reference {
            resource: <#parent as ::noxide::ResourceType>::KEY.into(),
        })
    } else if visible.is_some() || create_when.is_some() {
        return Err(syn::Error::new(
            ty.span(),
            "gate predicates require Id<Resource>",
        ));
    } else if min.is_some() || max.is_some() {
        let lower = min.map_or_else(|| quote!(None), |v| quote!(Some(#v)));
        let upper = max.map_or_else(|| quote!(None), |v| quote!(Some(#v)));
        quote! {
            match <#ty as ::noxide::FieldValue>::kind() {
                ::noxide::FieldKind::Integer { .. } => ::noxide::FieldKind::Integer { min: #lower, max: #upper },
                _ => panic!("min/max bounds require an integer field"),
            }
        }
    } else {
        quote!(<#ty as ::noxide::FieldValue>::kind())
    })
}

/// A reference gated by both predicates. A resource may have only one.
fn declare_gate(
    ty: &syn::Type,
    rust_name: &Ident,
    field_key: &LitStr,
    parent: &syn::Type,
    visible: Option<(Ident, Expr)>,
    create_when: Option<(Ident, Expr)>,
    gate: &mut GateState,
) -> syn::Result<()> {
    match (visible, create_when) {
        (Some((vf, vv)), Some((wf, wv))) => {
            if gate.present {
                return Err(syn::Error::new(
                    ty.span(),
                    "at most one gated reference field per resource",
                ));
            }
            gate.present = true;
            gate.field = stable_id(&rust_name.to_string());
            let vh = stable_id(&vf.to_string());
            let wh = stable_id(&wf.to_string());
            gate.tokens = quote!(Some(::noxide::__private::Gate {
                field: #field_key.into(),
                visible: ::noxide::__private::Visibility {
                    field: <#parent as ::noxide::FieldSpec<#vh>>::KEY.into(),
                    equals: ::noxide::FieldValue::encode(&#vv),
                },
                create_when: ::noxide::__private::Visibility {
                    field: <#parent as ::noxide::FieldSpec<#wh>>::KEY.into(),
                    equals: ::noxide::FieldValue::encode(&#wv),
                },
            }));
        }
        (None, None) => {}
        _ => {
            return Err(syn::Error::new(
                ty.span(),
                "a gate requires both visible(...) and create_when(...)",
            ));
        }
    }
    Ok(())
}

fn expiry_tokens(expiry: ExpiryOption) -> Tokens {
    expiry.map_or_else(|| quote!(None), |(field, seconds)| {
        let hash = stable_id(&field.to_string());
        quote!({
            fn check<T: ::noxide::FieldSpec<#hash, Value = ::noxide::Timestamp>>() {}
            check::<Self>();
            Some(::noxide::__private::expiry::ResourceExpiry {
                field: <Self as ::noxide::FieldSpec<#hash>>::KEY.into(),
                max_after: ::noxide::Duration::from_secs(#seconds).expect("admitted expiry horizon"),
            })
        })
    })
}

fn unique_tokens(name: &Ident, unique: &[(Ident, Ident)]) -> Vec<Tokens> {
    unique.iter().map(|(reference, account)| {
        let reference = stable_id(&reference.to_string());
        let account = stable_id(&account.to_string());
        quote!({
            const _: () = assert!(<<#name as ::noxide::FieldSpec<#reference>>::Value as ::noxide::FieldValue>::REFERENCE, "unique tuple requires a reference field");
            fn check<T: ::noxide::FieldSpec<#account, Value = ::noxide::AccountId>>() {}
            check::<Self>();
            ::noxide::__private::membership::MembershipUnique {
                reference: <Self as ::noxide::FieldSpec<#reference>>::KEY.into(),
                account: <Self as ::noxide::FieldSpec<#account>>::KEY.into(),
            }
        })
    }).collect()
}

fn search_tokens(name: &Ident, search: SearchOption) -> Tokens {
    search.map_or_else(|| quote!(None), |(fields, max_bytes)| {
        let hashes:Vec<_>=fields.iter().map(|field|stable_id(&field.to_string())).collect();
        quote!({
            const _: () = { #(assert!(<<#name as ::noxide::FieldSpec<#hashes>>::Value as ::noxide::FieldValue>::SEARCHABLE,"search indexes require Text fields");)* };
            let mut fields=vec![#(<#name as ::noxide::FieldSpec<#hashes>>::KEY.into()),*];
            fields.sort();
            Some(::noxide::__private::query::SearchIndex {
                tokenizer: ::noxide::__private::query::TOKENIZER_ID.into(), fields, max_bytes: #max_bytes,
            })
        })
    })
}

type ExpiryOption = Option<(Ident, i64)>;
type UniqueOptions = Vec<(Ident, Ident)>;
type SearchOption = Option<(Vec<Ident>, u32)>;
fn authority_options(
    input: &DeriveInput,
) -> syn::Result<(LitStr, ExpiryOption, UniqueOptions, SearchOption)> {
    let attrs: Vec<_> = input
        .attrs
        .iter()
        .filter(|a| a.path().is_ident("resource"))
        .collect();
    if attrs.len() != 1 {
        return Err(syn::Error::new(
            input.span(),
            "expected one #[resource(...)]",
        ));
    }
    let mut persistent_key = None;
    let mut expiry = None;
    let mut unique = Vec::new();
    let mut search = None;
    let mut tuples = BTreeSet::new();
    attrs[0].parse_nested_meta(|meta| {
        if meta.path.is_ident("key") && persistent_key.is_none() {
            persistent_key = Some(key(meta.value()?.parse()?)?);
        } else if meta.path.is_ident("expiry") && expiry.is_none() {
            let content;
            parenthesized!(content in meta.input);
            let field = content.parse::<Ident>()?;
            // The default is explicit in the emitted, approval-hashed contract.
            let mut seconds = noxide_protocol::expiry::MAX_EXPIRY_MILLIS / 1_000;
            if !content.is_empty() {
                content.parse::<Token![,]>()?;
                let bound = content.parse::<Ident>()?;
                if bound != "max_after_seconds" {
                    return Err(content.error("expected max_after_seconds"));
                }
                content.parse::<Token![=]>()?;
                seconds = content.parse::<LitInt>()?.base10_parse()?;
            }
            if !content.is_empty()
                || !(0..=noxide_protocol::expiry::MAX_EXPIRY_MILLIS / 1_000).contains(&seconds)
            {
                return Err(content.error("expiry horizon must be at most 30 days"));
            }
            expiry = Some((field, seconds));
        } else if meta.path.is_ident("search") && search.is_none() {
            let content;
            parenthesized!(content in meta.input);
            let option = content.parse::<Ident>()?;
            if option != "fields" {
                return Err(content.error("search requires fields(...), max_bytes=..."));
            }
            let names;
            parenthesized!(names in content);
            let fields: Vec<Ident> = names
                .parse_terminated(|input| input.parse::<Ident>(), Token![,])?
                .into_iter()
                .collect();
            let unique: BTreeSet<_> = fields.iter().map(ToString::to_string).collect();
            if fields.is_empty() || fields.len() > 4 || fields.len() != unique.len() {
                return Err(content.error("search requires one to four distinct fields"));
            }
            content.parse::<Token![,]>()?;
            let bound = content.parse::<Ident>()?;
            if bound != "max_bytes" {
                return Err(content.error("search requires max_bytes"));
            }
            content.parse::<Token![=]>()?;
            let bytes = content.parse::<LitInt>()?.base10_parse::<u32>()?;
            if !content.is_empty() || !(1..=16384).contains(&bytes) {
                return Err(content.error("search max_bytes must be 1..=16384"));
            }
            search = Some((fields, bytes));
        } else if meta.path.is_ident("unique") {
            let content;
            parenthesized!(content in meta.input);
            let reference = content.parse::<Ident>()?;
            content.parse::<Token![,]>()?;
            let account = content.parse::<Ident>()?;
            if !content.is_empty()
                || unique.len() == 4
                || !tuples.insert((reference.to_string(), account.to_string()))
            {
                return Err(content
                    .error("expected at most four distinct unique(reference, account) tuples"));
            }
            unique.push((reference, account));
        } else {
            return Err(meta.error("unknown or duplicate resource option"));
        }
        Ok(())
    })?;
    Ok((
        persistent_key
            .ok_or_else(|| syn::Error::new(input.span(), "missing persistent resource key"))?,
        expiry,
        unique,
        search,
    ))
}

#[cfg(test)]
mod authority_tests {
    use super::*;

    #[test]
    fn resource_authority_options_are_explicit_and_bounded() {
        for options in [
            "key=\"items\",expiry(expires,max_after_seconds=2592001)",
            "key=\"items\",expiry(expires),expiry(other)",
            "key=\"items\",unique(workspace,account),unique(workspace,account)",
            "key=\"items\",unique(a,b),unique(a,c),unique(a,d),unique(a,e),unique(a,f)",
        ] {
            let input: DeriveInput = syn::parse_str(&format!("#[resource({options})] struct Item {{ #[id] id: Id<Self>, #[field()] expires: Timestamp }}")).unwrap();
            assert!(expand_resource(input).is_err(), "{options}");
        }
    }
}
