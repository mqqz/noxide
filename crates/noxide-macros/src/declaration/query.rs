use crate::declaration::policy::{PolicyAtom, policy_tokens, resource_tokens};
use crate::declaration::{OperationDeclaration, marker};
use crate::syntax::stable_id;
use proc_macro2::TokenStream as Tokens;
use quote::{format_ident, quote};
use syn::spanned::Spanned;

pub(crate) fn expand_query(
    declaration: OperationDeclaration,
    item: syn::ItemStruct,
) -> syn::Result<Tokens> {
    marker(&item)?;
    if matches!(
        declaration.kind.to_string().as_str(),
        "count" | "sum" | "min" | "max"
    ) {
        return expand_aggregate(declaration, item);
    }

    let kind = match declaration.kind.to_string().as_str() {
        "list" => quote!(::noxide::__private::OperationKind::List),
        "read" => quote!(::noxide::__private::OperationKind::Read),
        _ => {
            return Err(syn::Error::new(
                declaration.kind.span(),
                "queries support list(Resource) or read(Resource)",
            ));
        }
    };
    check_query_capability(&declaration, &item)?;
    let public = declaration
        .policy
        .iter()
        .flatten()
        .any(|p| matches!(p, PolicyAtom::Public));
    check_query_shape(&declaration, &item, public)?;
    let query_trait = if declaration.via.is_some() {
        quote!(::noxide::FollowQuery)
    } else if declaration.kind == "list" {
        quote!(::noxide::ListQuery)
    } else {
        quote!(::noxide::ReadQuery)
    };
    let list = list_settings(&declaration);
    let name = &item.ident;
    let resource = &declaration.resource;
    if declaration.bind.is_some() {
        return Err(syn::Error::new(item.span(), "bind requires create"));
    }
    let scope = scope_tokens(&declaration, resource);
    let via = via_tokens(&declaration);
    let policy = policy_tokens(&declaration.policy, &declaration.resource);
    let policy_resources = resource_tokens(&declaration.policy);
    let vis = &item.vis;
    let filters = filter_tokens(&declaration, resource)?;
    let disclosures: Vec<_> = declaration
        .disclose
        .iter()
        .map(|field| {
            let hash = stable_id(&field.to_string());
            quote!(<#resource as ::noxide::FieldSpec<#hash>>::KEY.into())
        })
        .collect();
    let search = search_tokens(&declaration, resource);
    let range = range_tokens(&declaration, resource)?;
    let query_disclosures = query_disclosure_tokens(&declaration, &item, public, resource)?;
    let query = if declaration.search.is_some()
        || declaration.range.is_some()
        || !query_disclosures.is_empty()
    {
        quote!(Some({let mut disclose=vec![#(#query_disclosures),*];disclose.sort();::noxide::__private::query::Query{search:#search,range:#range,aggregate:None,disclose}}))
    } else {
        quote!(None)
    };
    let (projection, output, decode, visibility, fields) =
        query_projection(&declaration, name, vis, resource, public);
    let identity = if public {
        quote!(record.id().get())
    } else {
        quote!(::noxide::ResourceType::record_id(&**record))
    };
    let source = if let Some((source, _)) = &declaration.via {
        quote!(type Source = #source;)
    } else {
        Tokens::new()
    };
    Ok(quote! {
        #item
        #projection
        impl #query_trait for #name { #source }
        impl ::noxide::QueryType for #name {
            const PUBLIC: bool = #public;
            fn policy_resources() -> Vec<::noxide::__private::Resource> { #policy_resources }
            type Resource = #resource;
            type Output = #output;
            fn record_id(record: &Self::Output) -> u64 { #identity }
            fn from_record(record: ::noxide::__private::Record) -> Self::Output { #decode }
            fn operation() -> ::noxide::__private::Operation {
                ::noxide::__private::Operation {
                    maintenance: false,
                    query: #query, bind: Default::default(), scope: #scope, via: #via,
                    filter: vec![#(#filters),*], disclose: vec![#(#disclosures),*],
                list: #list, visibility: #visibility, fields: #fields,
                    id: ::noxide::stable_id(concat!("query:", module_path!(), "::", stringify!(#name))),
                    resource: <#resource as ::noxide::ResourceType>::definition().id,
                    kind: #kind, policy: #policy,
                }
            }
        }
    })
}

fn check_query_capability(
    declaration: &OperationDeclaration,
    item: &syn::ItemStruct,
) -> syn::Result<()> {
    if declaration
        .policy
        .iter()
        .flatten()
        .any(|p| matches!(p, PolicyAtom::Capability))
    {
        return Err(syn::Error::new(
            item.span(),
            "capability requires update or delete",
        ));
    }
    Ok(())
}

/// A query accepts only its own clauses. Public queries name what they project and
/// must disclose every filter field they do not.
fn check_query_shape(
    declaration: &OperationDeclaration,
    item: &syn::ItemStruct,
    public: bool,
) -> syn::Result<()> {
    if public && (declaration.visible.is_none() || declaration.fields.is_empty()) {
        return Err(syn::Error::new(
            item.span(),
            "public queries require visible(...) and nonempty fields(...)",
        ));
    }
    if declaration.redirect.is_some()
        || declaration.inspect.is_some()
        || (!public && (!declaration.fields.is_empty() || declaration.visible.is_some()))
        || !declaration.inspection_fields.is_empty()
        || declaration.version != 1
    {
        return Err(syn::Error::new(
            item.span(),
            "query declarations accept only an operation and allow policy",
        ));
    }
    let inferred: std::collections::BTreeSet<_> = declaration
        .filter
        .iter()
        .filter(|(f, _)| public && !declaration.fields.contains(f))
        .map(|(f, _)| f.to_string())
        .collect();
    let disclosed: std::collections::BTreeSet<_> = declaration
        .disclose
        .iter()
        .map(ToString::to_string)
        .collect();
    if inferred != disclosed || disclosed.len() != declaration.disclose.len() {
        return Err(syn::Error::new(
            item.span(),
            "disclose must name exactly unprojected public filter fields",
        ));
    }
    Ok(())
}

fn list_settings(declaration: &OperationDeclaration) -> Tokens {
    let page_size = declaration.page_size.unwrap_or(3);
    let order = if declaration
        .order
        .as_ref()
        .is_some_and(|o| o == "created_desc")
    {
        quote!(::noxide::__private::ListOrder::CreatedDesc)
    } else {
        quote!(::noxide::__private::ListOrder::CreatedAsc)
    };
    let order = if let Some((field, direction, mode)) = &declaration.scalar_order {
        let hash = stable_id(&field.to_string());
        let resource = &declaration.resource;
        let direction = if direction == "ascending" {
            quote!(::noxide::__private::query::Direction::Ascending)
        } else {
            quote!(::noxide::__private::query::Direction::Descending)
        };
        let mode = if mode == "immutable" {
            quote!(::noxide::__private::query::SortMode::Immutable)
        } else {
            quote!(::noxide::__private::query::SortMode::LiveView)
        };
        quote!(::noxide::__private::ListOrder::Field {field:<#resource as ::noxide::FieldSpec<#hash>>::KEY.into(), direction:#direction, mode:#mode})
    } else {
        order
    };
    let preview = match &declaration.preview {
        None => quote!(None),
        Some(route) => {
            let route = route
                .as_ref()
                .map_or_else(|| quote!(None), |route| quote!(Some(#route::id())));
            quote!(Some(::noxide::__private::Preview { see_all: #route }))
        }
    };
    if declaration.kind == "list" {
        quote!(Some(::noxide::__private::ListSettings { preview: #preview, order: #order, page_size: #page_size }))
    } else {
        quote!(None)
    }
}

fn scope_tokens(declaration: &OperationDeclaration, resource: &syn::Type) -> Tokens {
    if let Some(field) = &declaration.scope {
        let hash = stable_id(&field.to_string());
        quote!({
            const _: () = {
                assert!(<<#resource as ::noxide::FieldSpec<#hash>>::Value as ::noxide::FieldValue>::REFERENCE, "scope requires reference");
                assert!(<#resource as ::noxide::ResourceType>::GATE_FIELD == 0 || <#resource as ::noxide::ResourceType>::GATE_FIELD == #hash, "scope must name gate field");
            };
            let definition = <#resource as ::noxide::ResourceType>::definition();
            let field = <#resource as ::noxide::FieldSpec<#hash>>::KEY;
            assert!(definition.gate.as_ref().is_none_or(|g| g.field == field), "scope must name gate field");
            Some(field.into())
        })
    } else if declaration.kind == "list" {
        quote!(<#resource as ::noxide::ResourceType>::definition().gate.map(|g| g.field))
    } else {
        quote!(None)
    }
}

fn filter_tokens(
    declaration: &OperationDeclaration,
    resource: &syn::Type,
) -> syn::Result<Vec<Tokens>> {
    declaration.filter.iter().map(|(field, value)| -> syn::Result<Tokens> {
        let hash = stable_id(&field.to_string());
        let operand = if let syn::Expr::Call(call) = value && matches!(call.func.as_ref(), syn::Expr::Path(path) if path.path.is_ident("param")) {
            if call.args.len() != 1 { return Err(syn::Error::new(value.span(), "param requires one name")); }
            let syn::Expr::Path(path) = &call.args[0] else { return Err(syn::Error::new(value.span(), "param requires a name")); };
            let name = path.path.get_ident().ok_or_else(|| syn::Error::new(value.span(), "param requires a name"))?.to_string();
            quote!(::noxide::__private::Operand::Param(#name.into()))
        } else {
            quote!({ let value: &<#resource as ::noxide::FieldSpec<#hash>>::Value = &(#value); ::noxide::__private::Operand::Literal(::noxide::FieldValue::encode(value)) })
        };
        Ok(quote!({
            const _: () = assert!(<<#resource as ::noxide::FieldSpec<#hash>>::Value as ::noxide::FieldValue>::FILTERABLE, "filter requires boolean or choice");
            ::noxide::__private::Condition { field: <#resource as ::noxide::FieldSpec<#hash>>::KEY.into(), equals: #operand }
        }))
    }).collect::<syn::Result<_>>()
}

fn search_tokens(declaration: &OperationDeclaration, resource: &syn::Type) -> Tokens {
    if let Some((fields, parameter)) = &declaration.search {
        let hashes: Vec<_> = fields
            .iter()
            .map(|field| stable_id(&field.to_string()))
            .collect();
        let parameter = parameter.to_string();
        quote!(Some({ const _: () = { #(assert!(<<#resource as ::noxide::FieldSpec<#hashes>>::Value as ::noxide::FieldValue>::SEARCHABLE,"search requires Text fields");)* }; let mut fields=vec![#(<#resource as ::noxide::FieldSpec<#hashes>>::KEY.into()),*];fields.sort();::noxide::__private::query::Search{fields,parameter:#parameter.into()} }))
    } else {
        quote!(None)
    }
}

fn range_tokens(declaration: &OperationDeclaration, resource: &syn::Type) -> syn::Result<Tokens> {
    Ok(if let Some((field, lower, upper)) = &declaration.range {
        let hash = stable_id(&field.to_string());
        let bound = |value: &Option<(syn::Expr, bool)>| -> syn::Result<Tokens> {
            let Some((expression, inclusive)) = value else {
                return Ok(quote!(None));
            };
            let value = query_operand(expression, resource, hash)?;
            Ok(quote!(Some(::noxide::__private::query::Bound{value:#value,inclusive:#inclusive})))
        };
        let lower = bound(lower)?;
        let upper = bound(upper)?;
        quote!(Some(::noxide::__private::query::Range{field:<#resource as ::noxide::FieldSpec<#hash>>::KEY.into(),lower:#lower,upper:#upper}))
    } else {
        quote!(None)
    })
}

/// Each inference a public query reveals must be disclosed, exactly.
fn query_disclosure_tokens(
    declaration: &OperationDeclaration,
    item: &syn::ItemStruct,
    public: bool,
    resource: &syn::Type,
) -> syn::Result<Vec<Tokens>> {
    let mut query_disclosures = Vec::new();
    for (kind, names, expected) in [
        (
            "Search",
            &declaration.disclose_search,
            declaration
                .search
                .as_ref()
                .map_or_else(Vec::new, |(fields, _)| fields.clone()),
        ),
        (
            "Order",
            &declaration.disclose_order,
            declaration
                .scalar_order
                .as_ref()
                .map_or_else(Vec::new, |(field, _, _)| vec![field.clone()]),
        ),
        (
            "Range",
            &declaration.disclose_range,
            declaration
                .range
                .as_ref()
                .map_or_else(Vec::new, |(field, _, _)| vec![field.clone()]),
        ),
    ] {
        let expected: std::collections::BTreeSet<_> = expected
            .iter()
            .filter(|field| public && !declaration.fields.contains(field))
            .map(ToString::to_string)
            .collect();
        let actual: std::collections::BTreeSet<_> = names.iter().map(ToString::to_string).collect();
        if expected != actual || actual.len() != names.len() {
            return Err(syn::Error::new(
                item.span(),
                "query disclosure must exactly name unprojected public inference fields",
            ));
        }
        let kind = format_ident!("{kind}");
        for field in names {
            let hash = stable_id(&field.to_string());
            query_disclosures.push(quote!(::noxide::__private::query::Disclosure::#kind{field:<#resource as ::noxide::FieldSpec<#hash>>::KEY.into()}));
        }
    }
    Ok(query_disclosures)
}

/// How a record reaches the guest: the whole resource, or only a public projection.
fn query_projection(
    declaration: &OperationDeclaration,
    name: &syn::Ident,
    vis: &syn::Visibility,
    resource: &syn::Type,
    public: bool,
) -> (Tokens, Tokens, Tokens, Tokens, Tokens) {
    let output_name = format_ident!("{name}Record");
    if public {
        let names = &declaration.fields;
        let mut identity = "__noxide_record_id".to_owned();
        while names.iter().any(|name| name == identity.as_str()) {
            identity.push('_');
        }
        let identity = format_ident!("{identity}");
        let hashes: Vec<_> = names
            .iter()
            .map(|name| stable_id(&name.to_string()))
            .collect();
        let types: Vec<_> = hashes
            .iter()
            .map(|hash| quote!(<#resource as ::noxide::FieldSpec<#hash>>::Value))
            .collect();
        let keys: Vec<_> = hashes
            .iter()
            .map(|hash| quote!(<#resource as ::noxide::FieldSpec<#hash>>::KEY))
            .collect();
        let (field, value) = declaration.visible.as_ref().expect("checked visibility");
        let hash = stable_id(&field.to_string());
        (
            quote! {
                #vis struct #output_name { #identity: ::noxide::Id<#resource>, #(pub #names: #types),* }
                impl #output_name { pub fn id(&self) -> ::noxide::Id<#resource> { self.#identity } }
            },
            quote!(#output_name),
            quote!({
                assert_eq!(record.resource, <#resource as ::noxide::ResourceType>::definition().id, "host resource type");
                #output_name { #identity: ::noxide::Id::new(record.id), #(#names: <#types as ::noxide::FieldValue>::decode(record.fields.get(#keys).expect("host projected field"))),* }
            }),
            quote!(Some(::noxide::__private::Visibility { field: <#resource as ::noxide::FieldSpec<#hash>>::KEY.into(), equals: ::noxide::FieldValue::encode(&(#value)) })),
            quote!(Some(vec![#(#keys.into()),*])),
        )
    } else {
        (
            Tokens::new(),
            quote!(::noxide::QueryRecord<#name>),
            quote!(::noxide::QueryRecord::new(<#resource as ::noxide::ResourceType>::from_record(record))),
            quote!(None),
            quote!(None),
        )
    }
}

fn check_aggregate_overrides(
    declaration: &OperationDeclaration,
    item: &syn::ItemStruct,
) -> syn::Result<()> {
    if !declaration.policy.is_empty()
        || declaration.scope.is_some()
        || declaration.via.is_some()
        || declaration.bind.is_some()
        || declaration.preview.is_some()
        || !declaration.filter.is_empty()
        || !declaration.disclose.is_empty()
        || declaration.order.is_some()
        || declaration.scalar_order.is_some()
        || declaration.search.is_some()
        || declaration.range.is_some()
        || declaration.page_size.is_some()
        || !declaration.fields.is_empty()
        || declaration.visible.is_some()
        || declaration.redirect.is_some()
        || declaration.inspect.is_some()
        || !declaration.inspection_fields.is_empty()
        || !declaration.disclose_search.is_empty()
        || !declaration.disclose_order.is_empty()
        || !declaration.disclose_range.is_empty()
        || declaration.version != 1
    {
        return Err(syn::Error::new(
            item.span(),
            "aggregate copies its named List query; authority and selection overrides are forbidden",
        ));
    }
    Ok(())
}

fn via_tokens(declaration: &OperationDeclaration) -> Tokens {
    if let Some((source, field)) = &declaration.via {
        let hash = stable_id(&field.to_string());
        quote!(Some(::noxide::__private::Via { source: <#source as ::noxide::QueryType>::operation().id,
            field: <<#source as ::noxide::QueryType>::Resource as ::noxide::FieldSpec<#hash>>::KEY.into() }))
    } else {
        quote!(None)
    }
}

fn query_operand(expression: &syn::Expr, resource: &syn::Type, hash: u32) -> syn::Result<Tokens> {
    if let syn::Expr::Call(call) = expression
        && matches!(call.func.as_ref(),syn::Expr::Path(path) if path.path.is_ident("param"))
    {
        if call.args.len() != 1 {
            return Err(syn::Error::new(
                expression.span(),
                "param requires one name",
            ));
        }
        let syn::Expr::Path(path) = &call.args[0] else {
            return Err(syn::Error::new(expression.span(), "param requires a name"));
        };
        let name = path
            .path
            .get_ident()
            .ok_or_else(|| syn::Error::new(expression.span(), "param requires a name"))?
            .to_string();
        Ok(quote!(::noxide::__private::Operand::Param(#name.into())))
    } else {
        Ok(
            quote!({let value:&<#resource as ::noxide::FieldSpec<#hash>>::Value=&(#expression);::noxide::__private::Operand::Literal(::noxide::FieldValue::encode(value))}),
        )
    }
}
fn expand_aggregate(
    declaration: OperationDeclaration,
    item: syn::ItemStruct,
) -> syn::Result<Tokens> {
    let function = declaration.kind.to_string();
    let source = &declaration.resource;
    let name = &item.ident;
    check_aggregate_overrides(&declaration, &item)?;
    let disclose = declaration.disclose_aggregate;
    let (definition, output, decode, field, check) = if function == "count" {
        if declaration.aggregate_field.is_some() {
            return Err(syn::Error::new(item.span(), "count has no operand field"));
        }
        (
            quote!(::noxide::__private::query::AggregateFunction::Count),
            quote!(u64),
            quote!({
                let ::noxide::__private::query::AggregateValue::Count(value) = value else {
                    panic!("host count contract")
                };
                value
            }),
            quote!(None),
            quote!(),
        )
    } else {
        let operand = declaration
            .aggregate_field
            .as_ref()
            .ok_or_else(|| syn::Error::new(item.span(), "scalar aggregate requires a field"))?;
        let hash = stable_id(&operand.to_string());
        let resource = quote!(<#source as ::noxide::QueryType>::Resource);
        let value = quote!(<#resource as ::noxide::FieldSpec<#hash>>::Value);
        let key = quote!(<#resource as ::noxide::FieldSpec<#hash>>::KEY);
        let function_name = match function.as_str() {
            "sum" => format_ident!("Sum"),
            "min" => format_ident!("Min"),
            _ => format_ident!("Max"),
        };
        let definition = quote!(::noxide::__private::query::AggregateFunction::#function_name{field:#key.into()});
        let (output, decode, check) = if function == "sum" {
            (
                quote!(i64),
                quote!({
                    let ::noxide::__private::query::AggregateValue::Sum(value) = value else {
                        panic!("host sum contract")
                    };
                    value
                }),
                quote!(fn scalar<T: ::noxide::FieldSpec<#hash,Value=i64>>(){} scalar::<#resource>();),
            )
        } else {
            (
                quote!(Option<#value>),
                quote!(<#value as ::noxide::AggregateScalar>::decode_aggregate(value)),
                quote!(fn scalar<T: ::noxide::AggregateScalar>(){} scalar::<#value>();),
            )
        };
        (definition, output, decode, quote!(Some(#key.into())), check)
    };
    Ok(quote! {
        #item
        impl ::noxide::AggregateQuery for #name {
            type Resource=<#source as ::noxide::QueryType>::Resource;
            type Output=#output;
            fn policy_resources()->Vec<::noxide::__private::Resource>{<#source as ::noxide::QueryType>::policy_resources()}
            fn support_operations()->Vec<::noxide::__private::Operation>{vec![<#source as ::noxide::QueryType>::operation()]}
            fn decode(value: ::noxide::__private::query::AggregateValue)->Self::Output{#decode}
            fn operation()->::noxide::__private::Operation{
                fn list<T: ::noxide::ListQuery>(){} list::<#source>(); #check
                const _: ()=assert!(!<#source as ::noxide::QueryType>::PUBLIC||#disclose,"public aggregate inference requires disclose_aggregate");
                let mut operation=<#source as ::noxide::QueryType>::operation();
                let source=operation.id;
                operation.id=::noxide::stable_id(concat!("aggregate:",module_path!(),"::",stringify!(#name)));
                operation.kind=::noxide::__private::OperationKind::Aggregate;
                operation.list=None;
                let mut query=::noxide::__private::query::Query::default();
                query.aggregate=Some(::noxide::__private::query::Aggregate{source,function:#definition});
                if #disclose {query.disclose.push(::noxide::__private::query::Disclosure::Aggregate{field:#field});query.disclose.sort();}
                operation.query=Some(query);operation
            }
        }
    })
}
