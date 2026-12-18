using System.Windows.Controls;
using Aegis.App.Pages;

namespace Aegis.App.Helpers;

public class Dispatcher : UserControl
{
    public void SafeInvoke(FileEncryptionPage fileEncryptionPage, Action action)
    {
        // 'this' is your Window
        if (Dispatcher.CheckAccess())
            action();
        else
            Dispatcher.Invoke(action);
    }

    public async Task SafeInvokeAsync(Action action)
    {
        if (Dispatcher.CheckAccess())
            action();
        else
            await Dispatcher.InvokeAsync(action);
    }
}