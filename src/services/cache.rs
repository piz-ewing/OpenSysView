//! 通用派生数据缓存。
//!
//! 页面/视图中的派生数据（如进程页的可见行列表）按输入键缓存：输入未变化时
//! 直接复用上次构建结果，输入变化时才重新计算。渲染期间通过
//! [`DerivedCache::take_or_build`] 暂时取走值，结束时用 [`DerivedCache::restore`]
//! 放回，避免为了绕过 `&mut self` 借用而每帧克隆整份数据。

pub struct DerivedCache<K, V> {
    key: Option<K>,
    value: Option<V>,
}

impl<K, V> Default for DerivedCache<K, V> {
    fn default() -> Self {
        Self {
            key: None,
            value: None,
        }
    }
}

impl<K: PartialEq, V> DerivedCache<K, V> {
    /// 键匹配时取走缓存值；否则按新键重新构建。
    pub fn take_or_build(&mut self, key: K, build: impl FnOnce(&K) -> V) -> V {
        if self.key.as_ref() == Some(&key)
            && let Some(value) = self.value.take()
        {
            return value;
        }
        self.key = None;
        self.value = None;
        let value = build(&key);
        self.key = Some(key);
        value
    }

    /// 放回通过 [`take_or_build`](Self::take_or_build) 取走的值。
    pub fn restore(&mut self, value: V) {
        self.value = Some(value);
    }

    /// 当前缓存的值（仅在未被取走时存在）。
    pub fn value(&self) -> Option<&V> {
        self.value.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn reuses_value_for_same_key_and_rebuilds_on_change() {
        let cache = DerivedCache::<u32, String>::default();
        let mut cache = cache;
        let builds = Cell::new(0);
        let build = |key: &u32| {
            builds.set(builds.get() + 1);
            format!("v{key}")
        };
        let value = cache.take_or_build(1, build);
        assert_eq!(value, "v1");
        cache.restore(value);
        let value = cache.take_or_build(1, build);
        assert_eq!(value, "v1");
        assert_eq!(builds.get(), 1);
        assert!(cache.value().is_none());
        cache.restore(value);
        assert!(cache.value().is_some());
        let value = cache.take_or_build(2, build);
        assert_eq!(value, "v2");
        assert_eq!(builds.get(), 2);
        cache.restore(value);
        assert_eq!(cache.value().map(String::as_str), Some("v2"));
    }
}
