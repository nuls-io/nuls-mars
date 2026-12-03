//! Module lifecycle framework for NULS-Mars.

use std::any::{Any, TypeId};
use std::collections::{HashMap, HashSet};
use std::sync::{mpsc, Arc, Mutex, RwLock};

use thiserror::Error;

pub type Result<T> = std::result::Result<T, ModuleError>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ModuleError {
    #[error("module already registered: {0:?}")]
    DuplicateModule(ModuleId),
    #[error("module not registered: {0:?}")]
    UnknownModule(ModuleId),
    #[error("module {module:?} depends on missing module {dependency:?}")]
    MissingDependency {
        module: ModuleId,
        dependency: ModuleId,
    },
    #[error("dependency cycle detected at module {0:?}")]
    DependencyCycle(ModuleId),
    #[error("module {module:?} failed during {phase}: {message}")]
    Lifecycle {
        module: ModuleId,
        phase: &'static str,
        message: String,
    },
    #[error("service registry lock poisoned")]
    ServiceRegistryPoisoned,
    #[error("service already registered for type")]
    DuplicateService,
    #[error("service not found for type")]
    ServiceNotFound,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ModuleId {
    Network,
    Account,
    Ledger,
    Transaction,
    Block,
    Consensus,
    Contract,
    CrossChain,
    ChainManagement,
    ProtocolUpdate,
    Api,
    Privacy,
    Storage,
    Crypto,
    Custom(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleStatus {
    Registered,
    Initialized,
    Started,
    Ready,
    Stopped,
}

/// Process-local lifecycle notifications. Events coordinate modules after a
/// consensus decision; they never replace validation of committed blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleEvent {
    ProtocolUpgrade {
        chain_id: u16,
        from_version: u32,
        to_version: u32,
        activation_height: u64,
        manifest_hash: Vec<u8>,
    },
}

/// A non-blocking in-process event fan-out service.
#[derive(Clone, Default)]
pub struct ModuleEventBus {
    subscribers: Arc<Mutex<Vec<mpsc::Sender<ModuleEvent>>>>,
}

impl std::fmt::Debug for ModuleEventBus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let subscriber_count = self
            .subscribers
            .lock()
            .map(|entries| entries.len())
            .unwrap_or(0);
        formatter
            .debug_struct("ModuleEventBus")
            .field("subscriber_count", &subscriber_count)
            .finish()
    }
}

impl ModuleEventBus {
    pub fn subscribe(&self) -> Result<mpsc::Receiver<ModuleEvent>> {
        let (sender, receiver) = mpsc::channel();
        self.subscribers
            .lock()
            .map_err(|_| ModuleError::ServiceRegistryPoisoned)?
            .push(sender);
        Ok(receiver)
    }

    pub fn publish(&self, event: ModuleEvent) {
        if let Ok(mut subscribers) = self.subscribers.lock() {
            subscribers.retain(|subscriber| subscriber.send(event.clone()).is_ok());
        }
    }
}

pub trait Module: Send + Sync + 'static {
    fn id(&self) -> ModuleId;
    fn name(&self) -> &str;

    fn dependencies(&self) -> Vec<ModuleId> {
        Vec::new()
    }

    fn init(&mut self, ctx: &ModuleContext) -> Result<()>;
    fn start(&mut self, ctx: &ModuleContext) -> Result<()>;

    fn on_dependencies_ready(&mut self, _ctx: &ModuleContext) -> Result<()> {
        Ok(())
    }

    fn stop(&mut self) -> Result<()>;
}

#[derive(Debug, Clone, Default)]
pub struct ServiceRegistry {
    services: Arc<RwLock<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>>,
}

impl ServiceRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register<T>(&self, service: T) -> Result<()>
    where
        T: Send + Sync + 'static,
    {
        let mut services = self
            .services
            .write()
            .map_err(|_| ModuleError::ServiceRegistryPoisoned)?;
        let type_id = TypeId::of::<T>();
        if services.contains_key(&type_id) {
            return Err(ModuleError::DuplicateService);
        }
        services.insert(type_id, Arc::new(service));
        Ok(())
    }

    pub fn get<T>(&self) -> Result<Arc<T>>
    where
        T: Send + Sync + 'static,
    {
        let services = self
            .services
            .read()
            .map_err(|_| ModuleError::ServiceRegistryPoisoned)?;
        let service = services
            .get(&TypeId::of::<T>())
            .cloned()
            .ok_or(ModuleError::ServiceNotFound)?;
        service
            .downcast::<T>()
            .map_err(|_| ModuleError::ServiceNotFound)
    }

    pub fn contains<T>(&self) -> Result<bool>
    where
        T: Send + Sync + 'static,
    {
        Ok(self
            .services
            .read()
            .map_err(|_| ModuleError::ServiceRegistryPoisoned)?
            .contains_key(&TypeId::of::<T>()))
    }
}

#[derive(Debug, Clone, Default)]
pub struct ModuleContext {
    services: ServiceRegistry,
}

impl ModuleContext {
    pub fn new(services: ServiceRegistry) -> Self {
        Self { services }
    }

    pub fn services(&self) -> &ServiceRegistry {
        &self.services
    }
}

struct ManagedModule {
    module: Box<dyn Module>,
    status: ModuleStatus,
}

pub struct ModuleManager {
    modules: HashMap<ModuleId, ManagedModule>,
    registration_order: Vec<ModuleId>,
    lifecycle_order: Vec<ModuleId>,
    context: ModuleContext,
}

impl Default for ModuleManager {
    fn default() -> Self {
        let services = ServiceRegistry::new();
        services
            .register(ModuleEventBus::default())
            .expect("fresh module service registry accepts the event bus");
        Self {
            modules: HashMap::new(),
            registration_order: Vec::new(),
            lifecycle_order: Vec::new(),
            context: ModuleContext::new(services),
        }
    }
}

impl ModuleManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn context(&self) -> &ModuleContext {
        &self.context
    }

    pub fn services(&self) -> &ServiceRegistry {
        self.context.services()
    }

    pub fn register<M>(&mut self, module: M) -> Result<()>
    where
        M: Module,
    {
        let id = module.id();
        if self.modules.contains_key(&id) {
            return Err(ModuleError::DuplicateModule(id));
        }
        self.registration_order.push(id.clone());
        self.modules.insert(
            id,
            ManagedModule {
                module: Box::new(module),
                status: ModuleStatus::Registered,
            },
        );
        self.lifecycle_order.clear();
        Ok(())
    }

    pub fn status(&self, id: &ModuleId) -> Result<ModuleStatus> {
        self.modules
            .get(id)
            .map(|managed| managed.status)
            .ok_or_else(|| ModuleError::UnknownModule(id.clone()))
    }

    pub fn lifecycle_order(&self) -> &[ModuleId] {
        &self.lifecycle_order
    }

    pub fn initialize_all(&mut self) -> Result<()> {
        let order = self.topological_order()?;
        self.lifecycle_order = order.clone();
        let mut attempted = Vec::new();
        for id in &order {
            attempted.push(id.clone());
            if let Err(primary) = self.call_lifecycle(id, "init", |module, ctx| module.init(ctx)) {
                let cleanup = self.stop_modules_best_effort(attempted.into_iter().rev());
                return Err(merge_lifecycle_errors(primary, cleanup));
            }
            self.modules
                .get_mut(id)
                .expect("topological order only contains registered modules")
                .status = ModuleStatus::Initialized;
        }
        Ok(())
    }

    pub fn start_all(&mut self) -> Result<()> {
        if self.lifecycle_order.is_empty() {
            self.lifecycle_order = self.topological_order()?;
        }

        for id in self.lifecycle_order.clone() {
            if let Err(primary) = self.call_lifecycle(&id, "start", |module, ctx| module.start(ctx))
            {
                let cleanup =
                    self.stop_modules_best_effort(self.lifecycle_order.clone().into_iter().rev());
                return Err(merge_lifecycle_errors(primary, cleanup));
            }
            self.modules
                .get_mut(&id)
                .expect("lifecycle order only contains registered modules")
                .status = ModuleStatus::Started;
        }

        for id in self.lifecycle_order.clone() {
            if let Err(primary) =
                self.call_lifecycle(&id, "on_dependencies_ready", |module, ctx| {
                    module.on_dependencies_ready(ctx)
                })
            {
                let cleanup =
                    self.stop_modules_best_effort(self.lifecycle_order.clone().into_iter().rev());
                return Err(merge_lifecycle_errors(primary, cleanup));
            }
            self.modules
                .get_mut(&id)
                .expect("lifecycle order only contains registered modules")
                .status = ModuleStatus::Ready;
        }
        Ok(())
    }

    pub fn stop_all(&mut self) -> Result<()> {
        if self.lifecycle_order.is_empty() {
            self.lifecycle_order = self.topological_order()?;
        }

        let failures =
            self.stop_modules_best_effort(self.lifecycle_order.clone().into_iter().rev());
        if let Some(primary) = failures.first().cloned() {
            return Err(merge_lifecycle_errors(
                primary,
                failures.into_iter().skip(1).collect(),
            ));
        }
        Ok(())
    }

    fn stop_modules_best_effort(
        &mut self,
        ids: impl IntoIterator<Item = ModuleId>,
    ) -> Vec<ModuleError> {
        let mut failures = Vec::new();
        for id in ids {
            if self
                .modules
                .get(&id)
                .is_some_and(|managed| managed.status == ModuleStatus::Stopped)
            {
                continue;
            }
            match self.call_lifecycle(&id, "stop", |module, _ctx| module.stop()) {
                Ok(()) => {
                    self.modules
                        .get_mut(&id)
                        .expect("lifecycle order only contains registered modules")
                        .status = ModuleStatus::Stopped;
                }
                Err(error) => failures.push(error),
            }
        }
        failures
    }

    fn call_lifecycle(
        &mut self,
        id: &ModuleId,
        phase: &'static str,
        call: impl FnOnce(&mut dyn Module, &ModuleContext) -> Result<()>,
    ) -> Result<()> {
        let ctx = self.context.clone();
        let managed = self
            .modules
            .get_mut(id)
            .ok_or_else(|| ModuleError::UnknownModule(id.clone()))?;
        call(managed.module.as_mut(), &ctx).map_err(|err| ModuleError::Lifecycle {
            module: id.clone(),
            phase,
            message: err.to_string(),
        })
    }

    fn topological_order(&self) -> Result<Vec<ModuleId>> {
        let mut order = Vec::with_capacity(self.modules.len());
        let mut visiting = HashSet::new();
        let mut visited = HashSet::new();

        for id in &self.registration_order {
            self.visit(id, &mut visiting, &mut visited, &mut order)?;
        }

        Ok(order)
    }

    fn visit(
        &self,
        id: &ModuleId,
        visiting: &mut HashSet<ModuleId>,
        visited: &mut HashSet<ModuleId>,
        order: &mut Vec<ModuleId>,
    ) -> Result<()> {
        if visited.contains(id) {
            return Ok(());
        }
        if !visiting.insert(id.clone()) {
            return Err(ModuleError::DependencyCycle(id.clone()));
        }

        let managed = self
            .modules
            .get(id)
            .ok_or_else(|| ModuleError::UnknownModule(id.clone()))?;
        for dependency in managed.module.dependencies() {
            if !self.modules.contains_key(&dependency) {
                return Err(ModuleError::MissingDependency {
                    module: id.clone(),
                    dependency,
                });
            }
            self.visit(&dependency, visiting, visited, order)?;
        }

        visiting.remove(id);
        visited.insert(id.clone());
        order.push(id.clone());
        Ok(())
    }
}

fn merge_lifecycle_errors(primary: ModuleError, cleanup: Vec<ModuleError>) -> ModuleError {
    if cleanup.is_empty() {
        return primary;
    }
    let cleanup = cleanup
        .into_iter()
        .map(|error| error.to_string())
        .collect::<Vec<_>>()
        .join("; ");
    match primary {
        ModuleError::Lifecycle {
            module,
            phase,
            message,
        } => ModuleError::Lifecycle {
            module,
            phase,
            message: format!("{message}; additional cleanup failures: {cleanup}"),
        },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct TestService(&'static str);

    struct TestModule {
        id: ModuleId,
        name: &'static str,
        dependencies: Vec<ModuleId>,
        log: Arc<Mutex<Vec<String>>>,
        register_service: Option<TestService>,
        fail_phase: Option<&'static str>,
    }

    impl TestModule {
        fn new(id: ModuleId, dependencies: Vec<ModuleId>, log: Arc<Mutex<Vec<String>>>) -> Self {
            Self {
                id,
                name: "test",
                dependencies,
                log,
                register_service: None,
                fail_phase: None,
            }
        }

        fn with_service(mut self, service: TestService) -> Self {
            self.register_service = Some(service);
            self
        }

        fn failing(mut self, phase: &'static str) -> Self {
            self.fail_phase = Some(phase);
            self
        }

        fn log(&self, phase: &str) {
            self.log
                .lock()
                .unwrap()
                .push(format!("{:?}:{phase}", self.id));
        }

        fn fail_if_configured(&self, phase: &'static str) -> Result<()> {
            if self.fail_phase == Some(phase) {
                return Err(ModuleError::Lifecycle {
                    module: self.id.clone(),
                    phase,
                    message: "injected failure".to_owned(),
                });
            }
            Ok(())
        }
    }

    impl Module for TestModule {
        fn id(&self) -> ModuleId {
            self.id.clone()
        }

        fn name(&self) -> &str {
            self.name
        }

        fn dependencies(&self) -> Vec<ModuleId> {
            self.dependencies.clone()
        }

        fn init(&mut self, ctx: &ModuleContext) -> Result<()> {
            self.log("init");
            self.fail_if_configured("init")?;
            if let Some(service) = self.register_service.take() {
                ctx.services().register(service)?;
            }
            Ok(())
        }

        fn start(&mut self, _ctx: &ModuleContext) -> Result<()> {
            self.log("start");
            self.fail_if_configured("start")?;
            Ok(())
        }

        fn on_dependencies_ready(&mut self, _ctx: &ModuleContext) -> Result<()> {
            self.log("ready");
            self.fail_if_configured("ready")?;
            Ok(())
        }

        fn stop(&mut self) -> Result<()> {
            self.log("stop");
            self.fail_if_configured("stop")?;
            Ok(())
        }
    }

    #[test]
    fn service_registry_stores_and_retrieves_typed_services() {
        let registry = ServiceRegistry::new();

        registry.register(TestService("ledger")).unwrap();

        assert!(registry.contains::<TestService>().unwrap());
        assert_eq!(registry.get::<TestService>().unwrap().0, "ledger");
        assert_eq!(
            registry.register(TestService("other")).unwrap_err(),
            ModuleError::DuplicateService
        );
    }

    #[test]
    fn manager_runs_lifecycle_in_dependency_order_and_stops_reverse() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut manager = ModuleManager::new();
        manager
            .register(TestModule::new(
                ModuleId::Block,
                vec![ModuleId::Ledger],
                log.clone(),
            ))
            .unwrap();
        manager
            .register(TestModule::new(ModuleId::Ledger, Vec::new(), log.clone()))
            .unwrap();

        manager.initialize_all().unwrap();
        manager.start_all().unwrap();
        manager.stop_all().unwrap();

        assert_eq!(
            manager.lifecycle_order(),
            &[ModuleId::Ledger, ModuleId::Block]
        );
        assert_eq!(
            log.lock().unwrap().as_slice(),
            &[
                "Ledger:init",
                "Block:init",
                "Ledger:start",
                "Block:start",
                "Ledger:ready",
                "Block:ready",
                "Block:stop",
                "Ledger:stop",
            ]
        );
        assert_eq!(
            manager.status(&ModuleId::Ledger).unwrap(),
            ModuleStatus::Stopped
        );
        assert_eq!(
            manager.status(&ModuleId::Block).unwrap(),
            ModuleStatus::Stopped
        );
    }

    #[test]
    fn manager_exposes_services_registered_during_init() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut manager = ModuleManager::new();
        manager
            .register(
                TestModule::new(ModuleId::Ledger, Vec::new(), log)
                    .with_service(TestService("ledger")),
            )
            .unwrap();

        manager.initialize_all().unwrap();

        assert_eq!(manager.services().get::<TestService>().unwrap().0, "ledger");
    }

    #[test]
    fn manager_rejects_duplicate_modules() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut manager = ModuleManager::new();
        manager
            .register(TestModule::new(ModuleId::Ledger, Vec::new(), log.clone()))
            .unwrap();

        assert_eq!(
            manager
                .register(TestModule::new(ModuleId::Ledger, Vec::new(), log))
                .unwrap_err(),
            ModuleError::DuplicateModule(ModuleId::Ledger)
        );
    }

    #[test]
    fn manager_reports_missing_dependency() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut manager = ModuleManager::new();
        manager
            .register(TestModule::new(
                ModuleId::Block,
                vec![ModuleId::Ledger],
                log,
            ))
            .unwrap();

        assert_eq!(
            manager.initialize_all().unwrap_err(),
            ModuleError::MissingDependency {
                module: ModuleId::Block,
                dependency: ModuleId::Ledger,
            }
        );
    }

    #[test]
    fn manager_reports_dependency_cycles() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut manager = ModuleManager::new();
        manager
            .register(TestModule::new(
                ModuleId::Block,
                vec![ModuleId::Ledger],
                log.clone(),
            ))
            .unwrap();
        manager
            .register(TestModule::new(
                ModuleId::Ledger,
                vec![ModuleId::Block],
                log,
            ))
            .unwrap();

        assert!(matches!(
            manager.initialize_all().unwrap_err(),
            ModuleError::DependencyCycle(_)
        ));
    }

    #[test]
    fn manager_rolls_back_initialized_modules_when_init_fails() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut manager = ModuleManager::new();
        manager
            .register(TestModule::new(ModuleId::Ledger, Vec::new(), log.clone()))
            .unwrap();
        manager
            .register(
                TestModule::new(ModuleId::Block, vec![ModuleId::Ledger], log.clone())
                    .failing("init"),
            )
            .unwrap();

        assert!(matches!(
            manager.initialize_all(),
            Err(ModuleError::Lifecycle { phase: "init", .. })
        ));
        assert_eq!(
            log.lock().unwrap().as_slice(),
            &["Ledger:init", "Block:init", "Block:stop", "Ledger:stop"]
        );
        assert_eq!(
            manager.status(&ModuleId::Ledger).unwrap(),
            ModuleStatus::Stopped
        );
        assert_eq!(
            manager.status(&ModuleId::Block).unwrap(),
            ModuleStatus::Stopped
        );
    }

    #[test]
    fn manager_rolls_back_all_initialized_modules_when_start_fails() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut manager = ModuleManager::new();
        manager
            .register(TestModule::new(ModuleId::Ledger, Vec::new(), log.clone()))
            .unwrap();
        manager
            .register(
                TestModule::new(ModuleId::Block, vec![ModuleId::Ledger], log.clone())
                    .failing("start"),
            )
            .unwrap();
        manager.initialize_all().unwrap();

        assert!(matches!(
            manager.start_all(),
            Err(ModuleError::Lifecycle { phase: "start", .. })
        ));
        assert_eq!(
            log.lock().unwrap().as_slice(),
            &[
                "Ledger:init",
                "Block:init",
                "Ledger:start",
                "Block:start",
                "Block:stop",
                "Ledger:stop",
            ]
        );
        assert_eq!(
            manager.status(&ModuleId::Ledger).unwrap(),
            ModuleStatus::Stopped
        );
        assert_eq!(
            manager.status(&ModuleId::Block).unwrap(),
            ModuleStatus::Stopped
        );
    }

    #[test]
    fn manager_continues_reverse_shutdown_after_one_stop_fails() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut manager = ModuleManager::new();
        manager
            .register(TestModule::new(ModuleId::Ledger, Vec::new(), log.clone()))
            .unwrap();
        manager
            .register(
                TestModule::new(ModuleId::Block, vec![ModuleId::Ledger], log.clone())
                    .failing("stop"),
            )
            .unwrap();
        manager.initialize_all().unwrap();
        manager.start_all().unwrap();

        assert!(matches!(
            manager.stop_all(),
            Err(ModuleError::Lifecycle { phase: "stop", .. })
        ));
        let log = log.lock().unwrap();
        assert_eq!(&log[log.len() - 2..], &["Block:stop", "Ledger:stop"]);
        assert_eq!(
            manager.status(&ModuleId::Ledger).unwrap(),
            ModuleStatus::Stopped
        );
        assert_eq!(
            manager.status(&ModuleId::Block).unwrap(),
            ModuleStatus::Ready
        );
    }
}
