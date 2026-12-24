use super::*;
use noxide_store::statements::records as stmt;

impl Application {
    pub async fn submit(
        &self,
        cookie: &str,
        action: u32,
        submission: &str,
        csrf: &str,
        input: Fields,
    ) -> std::result::Result<Rendered, RequestError> {
        self.submit_with_capability(cookie, action, submission, csrf, input, None)
            .await
    }
    pub async fn submit_with_capability(
        &self,
        cookie: &str,
        action: u32,
        submission: &str,
        csrf: &str,
        input: Fields,
        capability: Option<&str>,
    ) -> std::result::Result<Rendered, RequestError> {
        let entry_scope = self.request_scope(self.runtime.limits().wall_time);
        entry_scope
            .run(async {
                let binding = manifest::web_action(&self.identity.manifest, action)
                    .map_err(|_| RequestError::InvalidRequest)?;
                let op = manifest::operation(&self.identity.manifest, binding.steps[0].operation)
                    .map_err(|_| RequestError::InvalidRequest)?;
                let admission = self
                    .admit_invocation(manifest::anonymous_action(op))
                    .await?;
                let owner = admission.owner;
                owner
                    .run(async {
                        let a = manifest::web_action(&self.identity.manifest, action)
                            .map_err(|_| RequestError::InvalidRequest)?;
                        let canonical = self
                            .canonical_action_input(a.core.id, &input)
                            .map_err(|_| RequestError::InvalidRequest)?;
                        let deadline = owner.work_deadline();
                        let mut budget = ExecutionBudget::new(self.runtime.limits(), deadline);
                        // A validated original receipt commits independently of the
                        // current delivery/read transaction's provider frontier.
                        let mut receipt_commit = None;
                        for _ in 0..3 {
                            budget.begin_attempt();
                            let prepared = timeout_at(
                                deadline,
                                self.prepare_with_commit_evidence(
                                    cookie,
                                    action,
                                    submission,
                                    csrf,
                                    &canonical,
                                    capability,
                                    &mut budget,
                                    &mut receipt_commit,
                                ),
                            )
                            .await;
                            let (mut tx, response) = match prepared {
                                Err(_) | Ok(Err(_)) if receipt_commit.is_some() => {
                                    return Ok(receipt_commit.take().unwrap().fallback);
                                }
                                Err(_) => return Err(RequestError::Rejected),
                                Ok(Err(error))
                                    if retryable(&error) && Instant::now() < deadline =>
                                {
                                    tokio::task::yield_now().await;
                                    continue;
                                }
                                Ok(Err(error)) => {
                                    return Err(error
                                        .downcast::<RequestError>()
                                        .unwrap_or_else(RequestError::database));
                                }
                                Ok(Ok(prepared)) => prepared,
                            };
                            let Some(mut tx) = tx.take() else {
                                return Ok(response.fallback);
                            };
                            match timeout_at(deadline, tx.commit()).await {
                                Ok(Ok(())) => {
                                    let Ok(calls) = budget.take_delivery_calls() else {
                                        return Ok(response.fallback);
                                    };
                                    return Ok(self
                                        .finish_navigation(response, deadline, calls)
                                        .await);
                                }
                                _ if tx.commit_acknowledged() || receipt_commit.is_some() => {
                                    // A confirmed commit remains committed even if gate cleanup
                                    // failed or was canceled. Deliver the prepared success;
                                    // fresh navigation cannot undo it.
                                    return Ok(response.fallback);
                                }
                                Ok(Err(error)) if !tx.commit_may_have_succeeded() && error.is::<crate::database::lifecycle::meter::StatementLimit>() => {
                                    // The actual COMMIT unit was refused before issue.
                                    // Cleanup remains owned; this is not a sent commit.
                                    if tx.rollback().await.is_err() {return Err(RequestError::OutcomeUnknown);}
                                    return Err(RequestError::Busy);
                                }
                                Ok(Err(error))
                                    if !tx.commit_may_have_succeeded() && retryable(&error) =>
                                {
                                    // SQLite busy can leave COMMIT's transaction active. A new
                                    // attempt is legal only after this rollback succeeds.
                                    if tx.rollback().await.is_err() {
                                        return Err(RequestError::OutcomeUnknown);
                                    }
                                }
                                _ => return Err(RequestError::OutcomeUnknown),
                            }
                        }
                        Err(RequestError::Busy)
                    })
                    .await
            })
            .await
    }

    pub async fn recover_form(
        &self,
        cookie: &str,
        action: u32,
        submission: &str,
        csrf: &str,
        input: &Fields,
        unknown: bool,
    ) -> Result<Rendered> {
        self.recover_form_with_capability(cookie, action, submission, csrf, input, unknown, None)
            .await
    }
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_lines)]
    pub async fn recover_form_with_capability(
        &self,
        cookie: &str,
        action: u32,
        submission: &str,
        csrf: &str,
        input: &Fields,
        unknown: bool,
        capability: Option<&str>,
    ) -> Result<Rendered> {
        let entry_scope = self.request_scope(self.runtime.limits().wall_time);
        entry_scope
            .run(async {
                let _request = self
                    .limits
                    .admission
                    .requests()
                    .request()
                    .await
                    .map_err(|_| RequestError::Busy)?;
                let _database = self
                    .limits
                    .admission
                    .database()
                    .acquire()
                    .await
                    .map_err(|_| RequestError::Busy)?;
                let owner = self.owned_request(
                    _request,
                    std::sync::Arc::new(_database),
                    None,
                    self.runtime.limits().wall_time,
                );
                let deadline = owner.work_deadline();
                owner
                    .run(async {
                        let mut budget = ExecutionBudget::new(self.runtime.limits(), deadline);
                        let mut retained_response = None;
                        let prepared = timeout_at(deadline, async {
                            let a = manifest::web_action(&self.identity.manifest, action)?;
                            let core = ActionCore::of(a.core)?;
                            let binding = manifest::web_binding(&self.identity.manifest, action)?;
                            let mut tx = self.database.begin(deadline.into_std()).await?;
                            self.admission(&mut tx, false).await?;
                            let now = security::now()?;
                            let now = self.observe_clock_write(&mut tx, now).await?;
                            let (token, session, principal) = self
                                .submission_identity(&mut tx, core, cookie, submission, csrf, now)
                                .await?;
                            let (_, selections) = self.action_input(a.core, input)?;
                            let grants = self.web_target_grants(
                                &token,
                                core,
                                binding,
                                &selections,
                                &session,
                                &principal,
                                now,
                            )?;
                            let targets: BTreeMap<_, _> = grants
                                .iter()
                                .map(|(name, grant)| (name.clone(), grant.identity().clone()))
                                .collect();
                            let receipt = self
                                .load_receipt(&mut tx, &token.nonce, &session.nonce)
                                .await?;
                            if let Some([digest, outcome]) = receipt.as_ref() {
                                let canonical = self.canonical_action_input(a.core.id, input).ok();
                                let expected = canonical
                                    .as_ref()
                                    .map(|input| {
                                        self.web_invocation_identity(
                                            binding,
                                            &token,
                                            &session,
                                            &principal,
                                            input.digest(),
                                            &targets,
                                        )
                                    })
                                    .transpose()?;

                                let response = if expected.as_ref() == Some(digest) {
                                    let validated = self.validate_receipt(&a, &targets, outcome)?;
                                    retained_response = Some(
                                        self.committed_recovery(&a, submission, csrf, input)
                                            .unwrap_or_else(|_| {
                                                navigation::Prepared::ready(navigation::success())
                                            }),
                                    );
                                    self.prepare_validated_response(
                                        &mut tx, &a, validated, &principal,
                                    )
                                    .await
                                    .or_else(|_| {
                                        self.committed_recovery(&a, submission, csrf, input)
                                    })?
                                } else {
                                    retained_response = Some(navigation::Prepared::ready(
                                        render::form_already_used(
                                            &self.web.presentation,
                                            &self.identity.manifest,
                                        )?,
                                    ));
                                    navigation::Prepared::ready(render::form_already_used(
                                        &self.web.presentation,
                                        &self.identity.manifest,
                                    )?)
                                };
                                if tx.commit().await.is_err() {
                                    return Ok(retained_response.take().unwrap());
                                }
                                return Ok(response);
                            }
                            let time = if crate::authority::uses_time(&self.identity.manifest) {
                                budget.spend(1)?;
                                Some(self.temporal_after_admission(&mut tx).await?)
                            } else {
                                None
                            };
                            let mut authority = self.authority_context(time)?;
                            match self
                                .resolve_action_targets(
                                    &mut tx,
                                    &mut authority,
                                    core,
                                    &grants,
                                    &principal,
                                    capability,
                                    now,
                                    &mut budget,
                                )
                                .await
                            {
                                Ok(_) => self.authorize_create(core, &principal)?,
                                Err(error) if error.is::<action::ReviewConflict>() && unknown => {}
                                Err(error) if error.is::<action::ReviewConflict>() => {
                                    if a.targets.len() == 1
                                        && matches!(a.targets[0].source, TargetSource::Page { .. })
                                    {
                                        let target = targets[&a.targets[0].name].clone();
                                        let stored = repository::load(
                                            &mut tx,
                                            &self.identity.manifest,
                                            target.resource,
                                            target.id,
                                        )
                                        .await?
                                        .ok_or(repository::ReferenceUnavailable)?;
                                        return self
                                            .settle(
                                                &a,
                                                action::Settled::Conflict { target, stored },
                                                submission,
                                                csrf,
                                                input,
                                                Some((&session, now)),
                                            )
                                            .map(navigation::Prepared::ready);
                                    }
                                    return Ok(navigation::Prepared::ready(
                                        render::target_conflict(),
                                    ));
                                }
                                Err(error) if error.is::<repository::ReferenceUnavailable>() => {
                                    return self
                                        .settle(
                                            &a,
                                            action::Settled::Unavailable,
                                            submission,
                                            csrf,
                                            input,
                                            None,
                                        )
                                        .map(navigation::Prepared::ready);
                                }
                                Err(error) => return Err(error),
                            }
                            let credentials = FormCredentials {
                                upload_ticket: self.bound_upload_ticket(action, submission),
                                selections: Default::default(),
                                selected: Default::default(),
                                csrf: csrf.into(),
                                submission: submission.into(),
                                values: Fields::new(),
                            };
                            let rendered = render::recovery(
                                &self.web.presentation,
                                &self.identity.manifest,
                                action,
                                &credentials,
                                input,
                                render::Recovery::Retry { unknown },
                            )?;
                            tx.commit().await?;
                            Ok(navigation::Prepared::ready(rendered))
                        })
                        .await;
                        let prepared = match prepared {
                            Ok(Ok(prepared)) => prepared,
                            _ if retained_response.is_some() => retained_response.take().unwrap(),
                            Ok(Err(error)) => return Err(error),
                            Err(error) => return Err(error.into()),
                        };
                        let Ok(calls) = budget.take_delivery_calls() else {
                            return Ok(prepared.fallback);
                        };
                        Ok(self.finish_navigation(prepared, deadline, calls).await)
                    })
                    .await
            })
            .await
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn prepare(
        &self,
        cookie: &str,
        action: u32,
        submission: &str,
        csrf: &str,
        canonical: &CanonicalActionInput,
        capability: Option<&str>,
        budget: &mut ExecutionBudget,
    ) -> Result<(Option<Transaction>, navigation::Prepared)> {
        self.prepare_with_commit_evidence(
            cookie, action, submission, csrf, canonical, capability, budget, &mut None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn prepare_with_commit_evidence(
        &self,
        cookie: &str,
        action: u32,
        submission: &str,
        csrf: &str,
        canonical: &CanonicalActionInput,
        capability: Option<&str>,
        budget: &mut ExecutionBudget,
        receipt_commit: &mut Option<navigation::Prepared>,
    ) -> Result<(Option<Transaction>, navigation::Prepared)> {
        let a = manifest::web_action(&self.identity.manifest, action)?;
        let input = canonical.web_fields();
        let input = &input;
        let binding = manifest::web_binding(&self.identity.manifest, action)?;
        let mut tx = self.database.begin(budget.deadline.into_std()).await?;
        self.admission(&mut tx, false).await?;
        let (context, session, now) = self
            .admit_web_invocation(
                &mut tx, binding.id, cookie, submission, csrf, canonical, capability,
            )
            .await?;
        let attempt = self.attempt_action(tx, context, budget).await;
        let _wasm = budget.wasm.take();
        let (mut tx, receipt, nonce) = match attempt? {
            action::Attempt::Aborted { error } => return Err(error),
            action::Attempt::Settled(outcome) => {
                return Ok((
                    None,
                    navigation::Prepared::ready(self.settle(
                        &a,
                        outcome,
                        submission,
                        csrf,
                        input,
                        Some((&session, now)),
                    )?),
                ));
            }
            action::Attempt::Commit { tx, receipt, nonce } => (tx, receipt, Some(nonce)),
            action::Attempt::Replay { tx, receipt } => (tx, receipt, None),
        };
        let validated = self.validate_receipt(&a, &receipt.targets, &receipt.payload)?;
        if nonce.is_none() {
            *receipt_commit = Some(
                self.committed_recovery(&a, submission, csrf, input)
                    .unwrap_or_else(|_| navigation::Prepared::ready(navigation::success())),
            );
        }
        let response = self
            .prepare_validated_response(&mut tx, &a, validated, &receipt.principal)
            .await;
        let response = if nonce.is_none() {
            response.or_else(|_| self.committed_recovery(&a, submission, csrf, input))?
        } else {
            response?
        };
        if let Some(nonce) = nonce {
            Self::write_receipt(&mut tx, &nonce, &receipt.payload, budget.deadline).await?;
        }
        Ok((Some(tx), response))
    }

    fn settle(
        &self,
        a: &manifest::WebAction<'_>,
        outcome: action::Settled,
        submission: &str,
        csrf: &str,
        input: &Fields,
        refresh: Option<(&Token, i64)>,
    ) -> Result<Rendered> {
        use action::Settled;
        let (errors, message) = match outcome {
            Settled::Unavailable => {
                return render::unavailable(&self.web.presentation, &self.identity.manifest);
            }
            Settled::TargetConflict => return Ok(render::target_conflict()),
            Settled::Conflict { target, stored } => {
                let (session, now) =
                    refresh.ok_or_else(|| anyhow::anyhow!("missing web refresh identity"))?;
                return self.conflict(a, session, now, target, &stored, input);
            }
            Settled::Rejected(rejection) => match rejection.into_rejection() {
                ActionRejection::Rejected {
                    field_errors,
                    message,
                } => (field_errors, message),
                ActionRejection::GuardRejected {
                    input: Some(input),
                    message,
                } => (
                    Fields::from([(input, message)]),
                    "Review the highlighted fields.".into(),
                ),
                ActionRejection::GuardRejected {
                    input: None,
                    message,
                } => (Fields::new(), message),
            },
        };
        render::recovery(
            &self.web.presentation,
            &self.identity.manifest,
            a.id,
            &FormCredentials {
                upload_ticket: self.bound_upload_ticket(a.id, submission),
                selections: Default::default(),
                selected: Default::default(),
                csrf: csrf.into(),
                submission: submission.into(),
                values: Fields::new(),
            },
            input,
            render::Recovery::Rejected {
                errors: &errors,
                message: &message,
            },
        )
    }
}

impl Application {
    pub(super) async fn load_receipt(
        &self,
        tx: &mut Transaction,
        nonce: &str,
        subject: &str,
    ) -> Result<Option<[String; 2]>> {
        let query = stmt::receipt(tx, 4096);
        let rows = tx.rows(&query, &[nonce.into()]).await?;
        let Some([stored_subject, contract, digest, outcome]) = rows.into_iter().next() else {
            return Ok(None);
        };
        ensure!(
            stored_subject == subject && contract == self.identity.contract,
            RequestError::InvalidRequest
        );
        Ok(Some([digest, outcome]))
    }
}

#[cfg(test)]
mod parent_redirect_budget_tests {
    use super::*;
    use crate::{parent_tests, test_support as fixture};

    #[tokio::test]
    async fn rolled_back_parent_mutations_refresh_database_calls() {
        let tmp = tempfile::tempdir().unwrap();
        retry_case(Database::sqlite(tmp.path().join("redirect-retries.db"))).await;
    }
    async fn retry_case(db: Database) {
        let (app, m) = parent_tests::redirect_app(db.clone()).await;
        let form = app.view_page(None, 3, Some(10), None).await.unwrap();
        let cookie = form.anonymous_cookie.unwrap();
        let html = String::from_utf8(form.body).unwrap();
        let submission = fixture::hidden(&html, "_submission");
        let csrf = fixture::hidden(&html, "_csrf");
        let input = Fields::from([
            ("body".into(), "retried reply".into()),
            ("published".into(), "true".into()),
        ]);
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let mut budget = ExecutionBudget::new(app.runtime.limits(), deadline);
        let canonical = app.canonical_action_input(m.actions[0].id, &input).unwrap();
        // Complete capture, mutation and response preparation on every attempt.
        // Rollbacks deterministically reproduce two known-aborted transactions
        // without relying on database lock timing or a provider-specific error.
        for attempt in 0..3 {
            budget.begin_attempt();
            let (tx, prepared) = app
                .prepare(
                    &cookie,
                    1,
                    &submission,
                    &csrf,
                    &canonical,
                    None,
                    &mut budget,
                )
                .await
                .unwrap();
            let mut tx = tx.unwrap();
            assert_eq!(budget.database_calls, 16 - 4 - 3);
            if attempt < 2 {
                tx.rollback().await.unwrap();
            } else {
                tx.commit().await.unwrap();
                let response = app
                    .finish_navigation(prepared, deadline, budget.take_delivery_calls().unwrap())
                    .await;
                let body = String::from_utf8(response.body).unwrap();
                assert!(body.contains("<pre>"));
                assert!(body.contains("href=\"/threads/10\""));
            }
        }
        let mut tx = db.begin_read(deadline.into_std()).await.unwrap();
        let storage = tx.storage_resource(&m, 1).await.unwrap();
        assert_eq!(
            tx.fetch::<1>(
                "SELECT CAST(COUNT(*) AS TEXT) FROM nx_records WHERE resource=$1 AND id>12",
                &[storage.into()]
            )
            .await
            .unwrap()[0][0],
            "1"
        );
        assert_eq!(
            tx.fetch::<1>("SELECT CAST(COUNT(*) AS TEXT) FROM nx_receipts", &[])
                .await
                .unwrap()[0][0],
            "1"
        );
        tx.commit().await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires NOXIDE_TEST_POSTGRES with CREATE DATABASE on a disposable cluster"]
    async fn postgres_rolled_back_parent_mutations_refresh_database_calls() {
        use sqlx::Connection;
        let url = std::env::var("NOXIDE_TEST_POSTGRES").unwrap();
        let mut admin = sqlx::PgConnection::connect(&url).await.unwrap();
        let name = format!(
            "nx_redirect_retry_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&mut admin)
            .await
            .unwrap();
        let mut case_url = url::Url::parse(&url).unwrap();
        case_url.set_path(&format!("/{name}"));
        retry_case(Database::postgres(case_url.as_str()).unwrap()).await;
        sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)"))
            .execute(&mut admin)
            .await
            .unwrap();
    }

    #[test]
    fn a_retry_refreshes_only_database_calls() {
        let deadline = Instant::now();
        let mut budget = ExecutionBudget::new(&Limits::default(), deadline);
        budget.fuel = 7;
        budget.host_calls = 5;
        budget.reserve_parent_redirect(true).unwrap();
        budget.spend(8).unwrap();
        assert!(
            budget.spend(1).is_err(),
            "one attempt stays within its calls"
        );
        budget.begin_attempt();
        assert_eq!((budget.fuel, budget.host_calls), (7, 5));
        assert_eq!(budget.deadline, deadline);
        assert_eq!(
            budget.take_delivery_calls().unwrap(),
            16,
            "an aborted attempt's navigation reservation is not carried over"
        );
    }
}
