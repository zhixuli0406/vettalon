use std::collections::{HashMap, HashSet};

use vettalon_contract::verification::Language;

use super::Candidate;
use crate::audit::verification::VerificationEvent;

pub(super) struct Binding {
    source: String,
    image: String,
    node: bool,
    challenges: HashSet<String>,
    transcripts: HashSet<String>,
}

impl Binding {
    pub(super) fn new(event: &VerificationEvent) -> Self {
        Self {
            source: event.ir.binding.source_sha256.clone(),
            image: event.envelope.backend.immutable_identity.clone(),
            node: event.ir.subject.language != Language::Python,
            challenges: HashSet::from([event.envelope.challenge_commitment.clone()]),
            transcripts: event.envelope.transcript_sha256.iter().cloned().collect(),
        }
    }

    pub(super) fn include_phase(&mut self, phase: &crate::audit::target_poc::TargetPocPhase) {
        self.challenges.insert(phase.nonce_commitment.clone());
        self.transcripts
            .extend(phase.transcript_sha256.iter().cloned());
    }
}

pub(super) fn enforce(candidates: &mut [Candidate]) {
    let mut sources = HashSet::new();
    let mut images = [HashSet::new(), HashSet::new()];
    let mut used = HashMap::new();
    let mut replayed = HashSet::new();
    let contested: HashSet<_> = candidates
        .iter()
        .filter(|candidate| candidate.conflicting_verdict)
        .filter_map(|candidate| candidate.finding.as_deref())
        .collect();
    let mut approved = HashSet::new();
    for candidate in candidates
        .iter()
        .filter(|candidate| candidate.tier.is_some())
    {
        let (Some(binding), Some(id)) = (&candidate.binding, candidate.finding.as_deref()) else {
            continue;
        };
        approved.insert(id);
        sources.insert(binding.source.as_str());
        images[usize::from(binding.node)].insert(binding.image.as_str());
        for (is_transcript, digest) in binding
            .challenges
            .iter()
            .map(|key| (false, key))
            .chain(binding.transcripts.iter().map(|key| (true, key)))
        {
            if let Some(previous) = used.insert((is_transcript, digest.as_str()), id)
                && previous != id
            {
                replayed.insert(previous);
                replayed.insert(id);
            }
        }
    }
    let source_mismatch = sources.len() > 1;
    let image_mismatch = images.map(|values| values.len() > 1);
    let conflicts: HashSet<String> = approved
        .intersection(&contested)
        .map(|id| (*id).into())
        .collect();
    let replayed: HashSet<String> = replayed.into_iter().map(str::to_owned).collect();
    for candidate in candidates {
        let mut reasons = Vec::new();
        if let Some(id) = candidate.finding.as_deref() {
            if (candidate.tier.is_some() || candidate.conflicting_verdict) && conflicts.contains(id)
            {
                reasons.push("conflicting_receipts");
            }
            if let Some(binding) = candidate
                .binding
                .as_ref()
                .filter(|_| candidate.tier.is_some())
            {
                if source_mismatch {
                    reasons.push("cross_batch_source_mismatch");
                }
                if image_mismatch[usize::from(binding.node)] {
                    reasons.push("cross_batch_image_mismatch");
                }
                if replayed.contains(id) {
                    reasons.push("duplicate_challenge_replay");
                }
            }
        }
        if !reasons.is_empty() {
            candidate.tier = None;
            candidate.reasons.extend(reasons);
        }
    }
}
