#[derive(Clone, Copy)]
pub struct Engine {
    pub base: u64,
    pub stored: u64,
    pub tip_block: Id,
    pub state: Head,
    // Height and AppHash extracted from the retained FinalizeBlock response.
    pub saved_response: Option<(u64, Id)>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum LastBlock {
    NoExtraBlock,
    RealApplication,
    SavedResponse,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    pub init_chain: bool,
    // Inclusive range through the engine state height. The last stored
    // block when store > state is handled separately, never counted twice.
    pub historical: Option<(u64, u64)>,
    pub last: LastBlock,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Halt {
    Heights,
    History,
    Conflict,
    Response,
}

/// The application head must be obtained after independently pinned reopen.
/// This planner never submits transactions or changes the application head.
pub fn plan(app: Head, engine: Engine) -> Result<Plan, Halt> {
    let Engine {
        base,
        stored,
        tip_block,
        state,
        saved_response,
    } = engine;
    if stored > i64::MAX as u64
        || app.height > stored
        || state.height > stored
        || stored - state.height > 1
        || base > stored
        || (base == 0) != (stored == 0)
    {
        return Err(Halt::Heights);
    }
    if (stored == 0) != (tip_block == [0; 32])
        || (state.height == 0) != (state.block == [0; 32])
        || (app.height == 0) != (app.block == [0; 32])
        || (stored == state.height && tip_block != state.block)
        || (stored > state.height && tip_block == state.block)
        || (app.height == state.height && app != state)
        || (app.height == stored && app.block != tip_block)
    {
        return Err(Halt::Conflict);
    }
    if app.height < base.saturating_sub(1) {
        return Err(Halt::History);
    }
    let historical = if app.height < state.height {
        Some((app.height + 1, state.height))
    } else {
        None
    };
    let last = if stored == state.height {
        LastBlock::NoExtraBlock
    } else if app.height == stored {
        if saved_response != Some((stored, app.app_hash)) {
            return Err(Halt::Response);
        }
        LastBlock::SavedResponse
    } else {
        LastBlock::RealApplication
    };
    Ok(Plan {
        init_chain: app.height == 0,
        historical,
        last,
    })
}

/// A stopped validator in the checked rejoin lab must have no recovery
/// work left. Even a recoverable pending tip is outside this protocol.
impl Engine {
    pub fn aligned_with(self, app: Head) -> bool {
        app.height > 0
            && self.state == app
            && self.stored == app.height
            && self.tip_block == app.block
            && self
                .saved_response
                .is_none_or(|r| r == (app.height, app.app_hash))
            && plan(app, self).is_ok()
    }
}
