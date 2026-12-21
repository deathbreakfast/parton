//! `MongoDB` replica-set allowlisted `docker exec` argv builders.

use super::super::types::{TemplatedExecId, ValidatedTemplatedExecParams};

/// Build argv for Mongo RS initiate / add / add-member / reconfig-member / stepDown.
///
/// The control plane uses `mongosh --eval` with fixed scripts built from validated
/// host/port/replica-set name (`user` on initiate) and the integer member settings. No free-text
/// shell.
#[must_use]
pub(crate) fn mongodb_templated_exec_argv(
    container_ref: &str,
    id: TemplatedExecId,
    params: &ValidatedTemplatedExecParams,
) -> Vec<String> {
    let eval = match id {
        TemplatedExecId::MongoRsInitiate => {
            // Idempotent: if rs.status() works, already initiated.
            format!(
                "try {{ rs.status() }} catch (e) {{ rs.initiate({{_id:'{}',members:[{{_id:0,host:'{}:{}'}}]}}) }}",
                params.user, params.primary_host, params.primary_port
            )
        }
        TemplatedExecId::MongoRsAdd => {
            format!(
                "try {{ rs.add('{}:{}') }} catch (e) {{ if (String(e).includes('already a member') || String(e).includes('Found two member')) {{ }} else {{ throw e }} }}",
                params.primary_host, params.primary_port
            )
        }
        TemplatedExecId::MongoRsAddMember => {
            let Some(m) = params.mongo_member else {
                return Vec::new();
            };
            format!(
                "try {{ rs.add({{host:'{}:{}',priority:{},votes:{}}}) }} catch (e) {{ if (String(e).includes('already a member') || String(e).includes('Found two member')) {{ print('already a member') }} else {{ throw e }} }}",
                params.primary_host, params.primary_port, m.priority, m.votes
            )
        }
        TemplatedExecId::MongoRsReconfigMember => {
            let Some(m) = params.mongo_member else {
                return Vec::new();
            };
            // A member that already has these settings is left alone (no config version bump).
            format!(
                "const c = rs.conf(); const m = c.members.find(x => x.host === '{}:{}'); if (!m) {{ throw new Error('member_not_found') }} if (m.priority !== {p} || m.votes !== {v}) {{ m.priority = {p}; m.votes = {v}; rs.reconfig(c, {{force:{f}}}) }}",
                params.primary_host,
                params.primary_port,
                p = m.priority,
                v = m.votes,
                f = m.force,
            )
        }
        TemplatedExecId::MongoRsStepDown => {
            "try { rs.stepDown() } catch (e) { if (String(e).includes('not currently a primary') || String(e).includes('not primary')) { } else { throw e } }"
                .to_string()
        }
        _ => return Vec::new(),
    };
    vec![
        "exec".into(),
        container_ref.to_string(),
        "mongosh".into(),
        "--quiet".into(),
        "--eval".into(),
        eval,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::types::{MongoMemberParam, ValidatedTemplatedExecParams};

    fn params_host(host: &str, port: u16, rs_name: &str) -> ValidatedTemplatedExecParams {
        ValidatedTemplatedExecParams {
            primary_host: host.into(),
            primary_port: port,
            user: rs_name.into(),
            cluster_node_id: String::new(),
            slot_start: 0,
            slot_end: 0,
            topology_peers: String::new(),
            object_url: crate::PresignedObjectUrl::default(),
            expected_sha256: String::new(),
            shard: None,
            config_dir: String::new(),
            mongo_member: None,
            nats_stream: None,
            nats_leaf: None,
        }
    }

    #[test]
    fn mongo_rs_initiate_argv_shape() {
        let args = mongodb_templated_exec_argv(
            "mongo-0",
            TemplatedExecId::MongoRsInitiate,
            &params_host("10.0.0.1", 27017, "rs-docs"),
        );
        assert_eq!(args[0], "exec");
        assert_eq!(args[1], "mongo-0");
        assert_eq!(args[2], "mongosh");
        assert_eq!(args[3], "--quiet");
        assert_eq!(args[4], "--eval");
        assert!(args[5].contains("rs.initiate"));
        assert!(args[5].contains("rs-docs"));
        assert!(args[5].contains("10.0.0.1:27017"));
        assert!(!args[5].contains(';') || args[5].contains("try"));
    }

    #[test]
    fn mongo_rs_add_argv_shape() {
        let args = mongodb_templated_exec_argv(
            "mongo-0",
            TemplatedExecId::MongoRsAdd,
            &params_host("10.0.0.2", 27017, ""),
        );
        assert_eq!(args[2], "mongosh");
        assert!(args[5].contains("rs.add"));
        assert!(args[5].contains("10.0.0.2:27017"));
    }

    fn params_member(force: bool) -> ValidatedTemplatedExecParams {
        let mut p = params_host("10.1.0.7", 27018, "");
        p.mongo_member = Some(MongoMemberParam {
            priority: 0,
            votes: 0,
            force,
        });
        p
    }

    #[test]
    fn mongo_rs_add_member_argv_carries_priority_and_votes() {
        let args = mongodb_templated_exec_argv(
            "mongo-0",
            TemplatedExecId::MongoRsAddMember,
            &params_member(false),
        );
        assert_eq!(
            &args[..5],
            ["exec", "mongo-0", "mongosh", "--quiet", "--eval"]
        );
        assert!(args[5].contains("rs.add({host:'10.1.0.7:27018',priority:0,votes:0})"));
        assert!(args[5].contains("already a member"));
    }

    #[test]
    fn mongo_rs_add_member_without_settings_builds_nothing() {
        let args = mongodb_templated_exec_argv(
            "mongo-0",
            TemplatedExecId::MongoRsAddMember,
            &params_host("10.1.0.7", 27018, ""),
        );
        assert_eq!(args, Vec::<String>::new());
    }

    #[test]
    fn mongo_rs_reconfig_member_argv_sets_member_and_force() {
        let mut p = params_member(false);
        p.mongo_member = Some(MongoMemberParam {
            priority: 5,
            votes: 1,
            force: false,
        });
        let args =
            mongodb_templated_exec_argv("mongo-0", TemplatedExecId::MongoRsReconfigMember, &p);
        let eval = &args[5];
        assert!(eval.contains("x.host === '10.1.0.7:27018'"));
        assert!(eval.contains("m.priority = 5; m.votes = 1;"));
        assert!(eval.contains("rs.reconfig(c, {force:false})"));
        assert!(eval.contains("member_not_found"));

        let forced = mongodb_templated_exec_argv(
            "mongo-0",
            TemplatedExecId::MongoRsReconfigMember,
            &params_member(true),
        );
        assert!(forced[5].contains("rs.reconfig(c, {force:true})"));
    }

    #[test]
    fn mongo_rs_step_down_argv_shape() {
        let args = mongodb_templated_exec_argv(
            "mongo-0",
            TemplatedExecId::MongoRsStepDown,
            &params_host("", 0, ""),
        );
        assert_eq!(args[2], "mongosh");
        assert!(args[5].contains("rs.stepDown"));
    }
}
