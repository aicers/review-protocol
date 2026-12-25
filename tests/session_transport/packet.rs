//! The packet storage, hold and extraction requests over real sessions.
#![cfg(feature = "test-support")]

use review_protocol::{
    request::Handler,
    service_id::{self, ServiceId},
    session::{AgentRequest, ServerHandle, SessionError, SessionOptions},
    test,
    types::{
        PacketExtractionRequest, PacketHold, PacketHoldAnswer, PacketJobStatus, PacketStorageRule,
        PacketStorageStatus, PacketUploadRequest,
    },
};
use uuid::Uuid;

use super::sessions;

/// The argument of an upload, which this test compares field by field.
#[derive(Clone, Debug)]
struct Upload(PacketUploadRequest);

impl PartialEq for Upload {
    fn eq(&self, other: &Self) -> bool {
        test::packet_upload_fields(&self.0) == test::packet_upload_fields(&other.0)
    }
}

/// One packet request with its argument.
#[derive(Clone, Debug, PartialEq)]
enum Request {
    SetStorageRules(Vec<PacketStorageRule>),
    SetHolds(Vec<PacketHold>),
    Hold(PacketHold),
    ReleaseHold(Uuid),
    StorageStatus,
    StartExtraction(PacketExtractionRequest),
    ExtractionStatus(Uuid),
    Upload(Upload),
    Cancel(Uuid),
}

/// The successful answer to a [`Request`].
#[derive(Clone, Debug, PartialEq)]
enum Answer {
    Done,
    Hold(PacketHoldAnswer),
    Storage(PacketStorageStatus),
    Job(PacketJobStatus),
}

impl Request {
    async fn send(&self, manager: &ServerHandle) -> Result<Answer, SessionError> {
        let done = |()| Answer::Done;
        match self {
            Self::SetStorageRules(rules) => manager.set_packet_storage_rules(rules).await.map(done),
            Self::SetHolds(holds) => manager.set_packet_holds(holds).await.map(done),
            Self::Hold(hold) => manager.hold_packets(hold).await.map(Answer::Hold),
            Self::ReleaseHold(id) => manager.release_packet_hold(*id).await.map(done),
            Self::StorageStatus => manager.packet_storage_status().await.map(Answer::Storage),
            Self::StartExtraction(request) => {
                manager.start_packet_extraction(request).await.map(done)
            }
            Self::ExtractionStatus(id) => {
                manager.packet_extraction_status(*id).await.map(Answer::Job)
            }
            Self::Upload(Upload(request)) => manager.upload_packets(request).await.map(done),
            Self::Cancel(id) => manager.cancel_packet_extraction(*id).await.map(done),
        }
    }

    fn service_id(&self) -> ServiceId {
        match self {
            Self::SetStorageRules(_) => service_id::PACKET_SET_STORAGE_RULES,
            Self::SetHolds(_) => service_id::PACKET_SET_HOLDS,
            Self::Hold(_) => service_id::PACKET_HOLD,
            Self::ReleaseHold(_) => service_id::PACKET_RELEASE_HOLD,
            Self::StorageStatus => service_id::PACKET_STORAGE_STATUS,
            Self::StartExtraction(_) => service_id::PACKET_START_EXTRACTION,
            Self::ExtractionStatus(_) => service_id::PACKET_EXTRACTION_STATUS,
            Self::Upload(_) => service_id::PACKET_UPLOAD,
            Self::Cancel(_) => service_id::PACKET_CANCEL_EXTRACTION,
        }
    }
}

/// Every request with every fixture of its argument and its answer.
fn exchanges() -> Vec<(Request, Answer)> {
    // Distinct IDs, so that a request that reached another method would show.
    let id = Uuid::from_u128;
    let hold = test::packet_holds().remove(0).remove(0);
    let done = |request| (request, Answer::Done);
    let mut exchanges = Vec::new();
    exchanges.extend(
        test::packet_storage_rules()
            .into_iter()
            .map(Request::SetStorageRules)
            .map(done),
    );
    exchanges.extend(
        test::packet_holds()
            .into_iter()
            .map(Request::SetHolds)
            .map(done),
    );
    exchanges.extend(
        test::packet_hold_answers()
            .into_iter()
            .map(|answer| (Request::Hold(hold.clone()), Answer::Hold(answer))),
    );
    exchanges.push(done(Request::ReleaseHold(id(1))));
    exchanges.extend(
        test::packet_storage_statuses()
            .into_iter()
            .map(|status| (Request::StorageStatus, Answer::Storage(status))),
    );
    exchanges.extend(
        test::packet_extraction_requests()
            .into_iter()
            .map(Request::StartExtraction)
            .map(done),
    );
    exchanges.extend(
        test::packet_job_statuses()
            .into_iter()
            .map(|status| (Request::ExtractionStatus(id(2)), Answer::Job(status))),
    );
    exchanges.extend(
        test::packet_upload_requests()
            .into_iter()
            .map(|request| Request::Upload(Upload(request)))
            .map(done),
    );
    exchanges.push(done(Request::Cancel(id(3))));
    exchanges
}

/// Records each request and gives it the scripted answer.
struct Sensor {
    answers: std::vec::IntoIter<Result<Answer, String>>,
    received: Vec<Request>,
}

impl Sensor {
    fn answer(&mut self, request: Request) -> Result<Answer, String> {
        self.received.push(request);
        self.answers.next().unwrap()
    }

    fn done(&mut self, request: Request) -> Result<(), String> {
        self.answer(request).map(|answer| match answer {
            Answer::Done => (),
            other => panic!("wrong answer: {other:?}"),
        })
    }
}

#[async_trait::async_trait]
impl Handler for Sensor {
    async fn set_packet_storage_rules(
        &mut self,
        rules: Vec<PacketStorageRule>,
    ) -> Result<(), String> {
        self.done(Request::SetStorageRules(rules))
    }

    async fn set_packet_holds(&mut self, holds: Vec<PacketHold>) -> Result<(), String> {
        self.done(Request::SetHolds(holds))
    }

    async fn hold_packets(&mut self, hold: PacketHold) -> Result<PacketHoldAnswer, String> {
        self.answer(Request::Hold(hold)).map(|answer| match answer {
            Answer::Hold(answer) => answer,
            other => panic!("wrong answer: {other:?}"),
        })
    }

    async fn release_packet_hold(&mut self, id: Uuid) -> Result<(), String> {
        self.done(Request::ReleaseHold(id))
    }

    async fn packet_storage_status(&mut self) -> Result<PacketStorageStatus, String> {
        self.answer(Request::StorageStatus)
            .map(|answer| match answer {
                Answer::Storage(status) => status,
                other => panic!("wrong answer: {other:?}"),
            })
    }

    async fn start_packet_extraction(
        &mut self,
        request: PacketExtractionRequest,
    ) -> Result<(), String> {
        self.done(Request::StartExtraction(request))
    }

    async fn packet_extraction_status(&mut self, job_id: Uuid) -> Result<PacketJobStatus, String> {
        self.answer(Request::ExtractionStatus(job_id))
            .map(|answer| match answer {
                Answer::Job(status) => status,
                other => panic!("wrong answer: {other:?}"),
            })
    }

    async fn upload_packets(&mut self, request: PacketUploadRequest) -> Result<(), String> {
        self.done(Request::Upload(Upload(request)))
    }

    async fn cancel_packet_extraction(&mut self, job_id: Uuid) -> Result<(), String> {
        self.done(Request::Cancel(job_id))
    }
}

/// Implements no packet request, only one existing push.
struct Unsupporting;

#[async_trait::async_trait]
impl Handler for Unsupporting {
    async fn update_config(&mut self) -> Result<(), String> {
        Ok(())
    }
}

/// Every request reaches the handler with the value that was sent and under
/// its own service ID, and the manager gets the handler's answer. An error the
/// handler returns is a remote rejection, and the same session goes on with the
/// next request after it.
#[tokio::test]
async fn packet_requests_reach_the_handler_over_one_session() {
    // Each exchange is answered, then refused with an error.
    let mut requests = Vec::new();
    let mut answers = Vec::new();
    for (request, answer) in exchanges() {
        requests.extend([request.clone(), request]);
        answers.extend([Ok(answer), Err("sensor error".to_string())]);
    }
    let mut sensor = Sensor {
        answers: answers.clone().into_iter(),
        received: Vec::new(),
    };
    let (manager, _, _, mut incoming) = sessions(SessionOptions::legacy_compatible()).await;
    let mut services = Vec::new();
    tokio::join!(
        async {
            for (request, expected) in requests.iter().zip(answers) {
                match (request.send(&manager).await, expected) {
                    (Ok(answer), Ok(expected)) => assert_eq!(answer, expected),
                    (Err(SessionError::RemoteRejection(message)), Err(expected)) => {
                        assert_eq!(message, expected);
                    }
                    (actual, expected) => panic!("{request:?}: {actual:?}, not {expected:?}"),
                }
            }
        },
        async {
            for _ in &requests {
                let stream = incoming.accept().await.unwrap();
                stream
                    .run(&mut sensor, |command| {
                        services.push(command.service_id());
                        Ok(())
                    })
                    .await
                    .unwrap();
            }
        }
    );
    assert_eq!(sensor.received, requests);
    let expected: Vec<_> = requests.iter().map(Request::service_id).collect();
    assert_eq!(services, expected);
}

/// A handler that implements none of the requests answers `not supported` to
/// each, and the session still serves another request after every one.
#[tokio::test]
async fn unimplemented_packet_requests_are_not_supported() {
    let exchanges = exchanges();
    let (manager, _, _, mut incoming) = sessions(SessionOptions::legacy_compatible()).await;
    tokio::join!(
        async {
            for (request, _) in &exchanges {
                let error = request.send(&manager).await.unwrap_err();
                assert!(
                    matches!(&error, SessionError::RemoteRejection(message)
                        if message == "not supported"),
                    "{request:?}: {error:?}"
                );
                manager.send_config_update_cmd().await.unwrap();
            }
        },
        async {
            for _ in 0..exchanges.len() * 2 {
                let stream = incoming.accept().await.unwrap();
                stream.run(&mut Unsupporting, |_| Ok(())).await.unwrap();
            }
        }
    );
}

/// The typed request stream hands out each request with the value that was
/// sent, and its reply carries the typed answer.
#[tokio::test]
async fn packet_requests_reach_the_typed_request_stream() {
    macro_rules! respond {
        ($request:expr, $reply:ident, $expected:expr, $answer:ident, $pattern:pat => $value:expr) => {{
            assert_eq!(&$request, $expected);
            let $pattern = $answer else {
                panic!("wrong answer: {:?}", $answer)
            };
            $reply.respond(Ok($value.clone())).await.unwrap();
        }};
    }

    let exchanges = exchanges();
    let (manager, _, _, mut incoming) = sessions(SessionOptions::legacy_compatible()).await;
    tokio::join!(
        async {
            for (request, answer) in &exchanges {
                assert_eq!(&request.send(&manager).await.unwrap(), answer);
            }
        },
        async {
            for (expected, answer) in &exchanges {
                let mut stream = incoming.accept().await.unwrap();
                match stream.next().await.unwrap().unwrap() {
                    AgentRequest::SetPacketStorageRules { request, reply } => {
                        respond!(Request::SetStorageRules(request), reply, expected, answer, Answer::Done => ());
                    }
                    AgentRequest::SetPacketHolds { request, reply } => {
                        respond!(Request::SetHolds(request), reply, expected, answer, Answer::Done => ());
                    }
                    AgentRequest::HoldPackets { request, reply } => {
                        respond!(Request::Hold(request), reply, expected, answer, Answer::Hold(value) => value);
                    }
                    AgentRequest::ReleasePacketHold { request, reply } => {
                        respond!(Request::ReleaseHold(request), reply, expected, answer, Answer::Done => ());
                    }
                    AgentRequest::PacketStorageStatus { request: (), reply } => {
                        respond!(Request::StorageStatus, reply, expected, answer, Answer::Storage(value) => value);
                    }
                    AgentRequest::StartPacketExtraction { request, reply } => {
                        respond!(Request::StartExtraction(request), reply, expected, answer, Answer::Done => ());
                    }
                    AgentRequest::PacketExtractionStatus { request, reply } => {
                        respond!(Request::ExtractionStatus(request), reply, expected, answer, Answer::Job(value) => value);
                    }
                    AgentRequest::UploadPackets { request, reply } => {
                        respond!(Request::Upload(Upload(request)), reply, expected, answer, Answer::Done => ());
                    }
                    AgentRequest::CancelPacketExtraction { request, reply } => {
                        respond!(Request::Cancel(request), reply, expected, answer, Answer::Done => ());
                    }
                    _ => panic!("wrong request"),
                }
                stream.finish().unwrap();
            }
        }
    );
}
