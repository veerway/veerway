package io.github.veerway.presentation

/**
 * qva-mv4r: string resources reach the ViewModel through this seam. R ids are plain Ints,
 * so no android type crosses into the presentation layer; the Activity implements it with
 * getString(). `format` takes nullable args because the diagnostic lines pass exception
 * messages (e.message) straight through, exactly like the old inline code.
 */
interface StringProvider {
    fun get(id: Int): String
    fun format(id: Int, vararg args: Any?): String
}

/**
 * qva-mv4r: keeps the oracle-pinned `socksUserText.value` / `socksPassText.value` spellings
 * alive in the Activity's handlers while the actual state lives in MainViewModel's UiState.
 */
class StringField(private val read: () -> String, private val write: (String) -> Unit) {
    var value: String
        get() = read()
        set(v) {
            write(v)
        }
}