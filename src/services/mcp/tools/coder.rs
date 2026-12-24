//! 编码转换、表达式求值、常量查询、AccessMask、算法与汇编类 MCP 工具。

use rmcp::{
    ErrorData, handler::server::wrapper::Parameters, model::CallToolResult, schemars, tool,
    tool_router,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::application::mcp::coder as api;
use crate::services::mcp::server::{McpServer, tool_result};

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CodepointsParams {
    pub text: String,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub width: Option<u32>,
    #[serde(default)]
    pub radix: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MathEvalParams {
    pub expr: String,
    #[serde(default)]
    pub size: Option<String>,
    #[serde(default)]
    pub signed: Option<bool>,
    #[serde(default)]
    pub endian: Option<String>,
    #[serde(default)]
    pub pretty: Option<bool>,
    #[serde(default)]
    pub pad0: Option<bool>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConstantsConvertParams {
    pub input: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LookupParams {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AccessMaskParams {
    pub kind: String,
    pub mask: String,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AlgorithmsParams {
    pub algorithm: String,
    #[serde(default)]
    pub input_mode: Option<String>,
    pub data: String,
    #[serde(default)]
    pub key: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AsmAssembleParams {
    pub code: String,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AsmDisassembleParams {
    pub input: String,
    #[serde(default)]
    pub arch: Option<String>,
}

#[tool_router(router = router_coder, vis = "pub")]
impl McpServer {
    #[tool(
        description = "Convert text to codepoint/byte representations (UTF-8/16/32, UTF-7, ASCII)"
    )]
    async fn codepoints_convert(
        &self,
        Parameters(params): Parameters<CodepointsParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("codepoints_convert", audit, ct, move |_| {
                    api::codepoints_convert(
                        &params.text,
                        params.format.as_deref(),
                        params.width,
                        params.radix.as_deref(),
                    )
                })
                .await,
        ))
    }

    #[tool(
        description = "Evaluate an integer/float expression and format the result as HEX/DEC/OCT/BIN/FLOAT/DOUBLE"
    )]
    async fn math_eval(
        &self,
        Parameters(params): Parameters<MathEvalParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("math_eval", audit, ct, move |_| {
                    api::math_eval(
                        &params.expr,
                        params.size.as_deref(),
                        params.signed,
                        params.endian.as_deref(),
                        params.pretty,
                        params.pad0,
                    )
                })
                .await,
        ))
    }

    #[tool(description = "Convert between DOS error code, NTSTATUS and HRESULT")]
    async fn constants_convert(
        &self,
        Parameters(params): Parameters<ConstantsConvertParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("constants_convert", audit, ct, move |_| {
                    api::constants_convert(&params.input)
                })
                .await,
        ))
    }

    #[tool(description = "Search the embedded NTSTATUS table")]
    async fn ntstatus_lookup(
        &self,
        Parameters(params): Parameters<LookupParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("ntstatus_lookup", audit, ct, move |_| {
                    api::ntstatus_lookup(params.query.as_deref(), params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Search the embedded Windows message ID table")]
    async fn winmsg_lookup(
        &self,
        Parameters(params): Parameters<LookupParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("winmsg_lookup", audit, ct, move |_| {
                    api::winmsg_lookup(params.query.as_deref(), params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Decode an access mask for an object type (process/thread/file/key/etc.)")]
    async fn access_mask(
        &self,
        Parameters(params): Parameters<AccessMaskParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("access_mask", audit, ct, move |_| {
                    api::access_mask(&params.kind, &params.mask, params.offset, params.limit)
                })
                .await,
        ))
    }

    #[tool(description = "Run Base64/CRC32/hash/URL/AES/DES/3DES/RC4/XOR algorithms")]
    async fn algorithms(
        &self,
        Parameters(params): Parameters<AlgorithmsParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("algorithms", audit, ct, move |_| {
                    api::algorithms(
                        &params.algorithm,
                        params.input_mode.as_deref(),
                        &params.data,
                        params.key.as_deref(),
                    )
                })
                .await,
        ))
    }

    #[tool(description = "Assemble x64/x86/x86_16 instructions with iced-x86")]
    async fn asm_assemble(
        &self,
        Parameters(params): Parameters<AsmAssembleParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("asm_assemble", audit, ct, move |_| {
                    api::asm_assemble(
                        &params.code,
                        params.arch.as_deref(),
                        params.format.as_deref(),
                    )
                })
                .await,
        ))
    }

    #[tool(description = "Disassemble hex bytes as x64/x86/x86_16 instructions")]
    async fn asm_disassemble(
        &self,
        Parameters(params): Parameters<AsmDisassembleParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let audit = crate::services::mcp::audit::params(&params);
        Ok(tool_result(
            self.inner
                .run_tool("asm_disassemble", audit, ct, move |_| {
                    api::asm_disassemble(&params.input, params.arch.as_deref())
                })
                .await,
        ))
    }
}
